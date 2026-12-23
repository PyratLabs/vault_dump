package core

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"sync/atomic"
	"testing"
	"time"

	hclog "github.com/hashicorp/go-hclog"
	vault "github.com/hashicorp/vault/api"
)

func init() { Logger = hclog.NewNullLogger() }

// setEnv stands in for VAULT_ADDR / VAULT_TOKEN, which are read at startup.
func setEnv(t *testing.T, addr, token string) {
	oldAddr, oldToken := EVaultAddr, EVaultToken
	EVaultAddr, EVaultToken = addr, token
	t.Cleanup(func() { EVaultAddr, EVaultToken = oldAddr, oldToken })
}

func TestAuthenticateReturnsErrorForBadAddress(t *testing.T) {
	setEnv(t, ":bad", "t")

	client, err := Authenticate()
	if err == nil || client != nil {
		t.Fatalf("want an error and no client, got client=%v err=%v", client, err)
	}
}

func TestAuthenticateTrimsTokenFile(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	if err := os.WriteFile(filepath.Join(home, ".vault-token"), []byte("s.abc\n"), 0600); err != nil {
		t.Fatal(err)
	}
	setEnv(t, "http://127.0.0.1:1", "")

	client, err := Authenticate()
	if err != nil {
		t.Fatal(err)
	}
	if got := client.Token(); got != "s.abc" {
		t.Errorf("token: got %q, want %q", got, "s.abc")
	}
}

type request struct{ method, path, body string }

// fakeVault answers every request with code and passes each request on.
func fakeVault(t *testing.T, code int) (*vault.Client, chan request) {
	reqs := make(chan request, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		reqs <- request{r.Method, r.URL.Path, string(body)}
		w.WriteHeader(code)
	}))
	t.Cleanup(srv.Close)

	client, err := vault.NewClient(&vault.Config{Address: srv.URL})
	if err != nil {
		t.Fatal(err)
	}
	return client, reqs
}

func TestCreateMountSendsDumpedSettings(t *testing.T) {
	client, reqs := fakeVault(t, http.StatusNoContent)

	err := CreateMount(client, MountDump{
		Mount:                 "e2e/apps/",
		Type:                  "kv",
		Description:           "apps",
		Options:               map[string]string{"version": "2"},
		Local:                 true,
		SealWrap:              true,
		ExternalEntropyAccess: true,
		Config: vault.MountConfigOutput{ // as sys/mounts reports it: TTLs in seconds
			DefaultLeaseTTL:         3600,
			MaxLeaseTTL:             7200,
			ListingVisibility:       "unauth",
			AuditNonHMACRequestKeys: []string{"a"},
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	req := <-reqs
	if req.method != http.MethodPost || req.path != "/v1/sys/mounts/e2e/apps" {
		t.Errorf("request: got %s %s, want POST /v1/sys/mounts/e2e/apps", req.method, req.path)
	}
	type config struct {
		DefaultLeaseTTL         string   `json:"default_lease_ttl"`
		MaxLeaseTTL             string   `json:"max_lease_ttl"`
		ListingVisibility       string   `json:"listing_visibility"`
		AuditNonHMACRequestKeys []string `json:"audit_non_hmac_request_keys"`
	}
	type body struct {
		Type                  string            `json:"type"`
		Description           string            `json:"description"`
		Options               map[string]string `json:"options"`
		Config                config            `json:"config"`
		Local                 bool              `json:"local"`
		SealWrap              bool              `json:"seal_wrap"`
		ExternalEntropyAccess bool              `json:"external_entropy_access"`
	}
	var got body
	if err := json.Unmarshal([]byte(req.body), &got); err != nil {
		t.Fatal(err)
	}
	want := body{"kv", "apps", map[string]string{"version": "2"}, config{"3600", "7200", "unauth", []string{"a"}}, true, true, true}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("mount request\n got: %+v\nwant: %+v\nbody: %s", got, want, req.body)
	}
}

func TestCreateMountReturnsVaultError(t *testing.T) {
	client, _ := fakeVault(t, http.StatusForbidden)

	if err := CreateMount(client, MountDump{Mount: "kv/", Type: "kv"}); err == nil {
		t.Error("want the permission error, got nil")
	}
}

func TestAuthenticateRetriesServerErrors(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1) == 1 {
			w.WriteHeader(http.StatusServiceUnavailable) // e.g. a standby during failover
			return
		}
		io.WriteString(w, `{"data":{"ok":true}}`)
	}))
	t.Cleanup(srv.Close)
	setEnv(t, srv.URL, "t")

	client, err := Authenticate()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.Logical().Read("secret/x"); err != nil {
		t.Errorf("one 503 should be retried, got %v after %d request(s)", err, calls.Load())
	}
}

func TestNewMountDumpKeepsMountSettings(t *testing.T) {
	got := NewMountDump("kv/", &vault.MountOutput{
		Type:                  "kv",
		Description:           "team secrets",
		Options:               map[string]string{"version": "2"},
		Config:                vault.MountConfigOutput{DefaultLeaseTTL: 60},
		Local:                 true,
		SealWrap:              true,
		ExternalEntropyAccess: true,
	})

	want := MountDump{
		Mount:                 "kv/",
		Type:                  "kv",
		Description:           "team secrets",
		Options:               map[string]string{"version": "2"},
		Config:                vault.MountConfigOutput{DefaultLeaseTTL: 60},
		Local:                 true,
		SealWrap:              true,
		ExternalEntropyAccess: true,
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got  %+v\nwant %+v", got, want)
	}
}

func TestAuthenticateTimeout(t *testing.T) {
	setEnv(t, "http://127.0.0.1:1", "t")
	for env, want := range map[string]time.Duration{"": 10 * time.Second, "90s": 90 * time.Second, "90": 90 * time.Second} {
		t.Setenv("VAULT_CLIENT_TIMEOUT", env)
		client, err := Authenticate()
		if err != nil {
			t.Fatal(err)
		}
		if got := client.ClientTimeout(); got != want {
			t.Errorf("VAULT_CLIENT_TIMEOUT=%q: got %s, want %s", env, got, want)
		}
	}

	t.Setenv("VAULT_CLIENT_TIMEOUT", "soon")
	if _, err := Authenticate(); err == nil {
		t.Error("an invalid VAULT_CLIENT_TIMEOUT should be an error")
	}
}
