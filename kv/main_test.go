package kv

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync"
	"testing"

	"github.com/PyratLabs/vault_dump/core"
	hclog "github.com/hashicorp/go-hclog"
	vault "github.com/hashicorp/vault/api"
)

func init() { core.Logger = hclog.NewNullLogger() }

type reply struct {
	code int
	body string
}

// fakeVault answers "METHOD /v1/path" (LIST for list calls) from routes and
// records PUT bodies by path. Unknown paths get Vault's empty 404.
func fakeVault(t *testing.T, routes map[string]reply) (*vault.Client, *sync.Map) {
	writes := &sync.Map{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		method := r.Method
		if r.URL.Query().Get("list") == "true" {
			method = "LIST"
		}
		if r.Method == http.MethodPut {
			body, _ := io.ReadAll(r.Body)
			writes.Store(r.URL.Path, string(body))
		}
		rep, ok := routes[method+" "+r.URL.Path]
		if !ok {
			rep = reply{404, `{"errors":[]}`}
		}
		w.WriteHeader(rep.code)
		io.WriteString(w, rep.body)
	}))
	t.Cleanup(srv.Close)

	client, err := vault.NewClient(&vault.Config{Address: srv.URL})
	if err != nil {
		t.Fatal(err)
	}
	return client, writes
}

func TestDumpKvMount(t *testing.T) {
	v2 := map[string]string{"version": "2"}
	tests := []struct {
		name        string
		mount       string
		options     map[string]string
		routes      map[string]reply
		want        map[string]map[string]string // path -> key -> value as JSON
		wantVersion int
		wantSkipped []string
	}{
		{
			name:    "v2 mount with a slash in its name keeps non-string values",
			mount:   "apps/prod/",
			options: v2,
			routes: map[string]reply{
				"LIST /v1/apps/prod/metadata":      {200, `{"data":{"keys":["db","team/"]}}`},
				"LIST /v1/apps/prod/metadata/team": {200, `{"data":{"keys":["api"]}}`},
				"GET /v1/apps/prod/data/db":        {200, `{"data":{"data":{"user":"app","port":5432,"tls":true},"metadata":{"version":1}}}`},
				"GET /v1/apps/prod/data/team/api":  {200, `{"data":{"data":{"token":"abc"},"metadata":{"version":3}}}`},
			},
			want: map[string]map[string]string{
				"apps/prod/db":       {"user": `"app"`, "port": `5432`, "tls": `true`},
				"apps/prod/team/api": {"token": `"abc"`},
			},
			wantVersion: 2,
		},
		{
			name:    "v2 mount where the token may list metadata/ but not the mount root",
			mount:   "secret/",
			options: v2,
			routes: map[string]reply{
				"LIST /v1/secret":          {403, `{"errors":["permission denied"]}`},
				"LIST /v1/secret/metadata": {200, `{"data":{"keys":["db"]}}`},
				"GET /v1/secret/data/db":   {200, `{"data":{"data":{"pass":"x"},"metadata":{"version":1}}}`},
			},
			want:        map[string]map[string]string{"secret/db": {"pass": `"x"`}},
			wantVersion: 2,
		},
		{
			name:    "v2 secret whose latest version is deleted is skipped, an empty one is kept",
			mount:   "secret/",
			options: v2,
			routes: map[string]reply{
				"LIST /v1/secret/metadata": {200, `{"data":{"keys":["gone","empty"]}}`},
				// what Vault answers for a deleted latest version
				"GET /v1/secret/data/gone":  {404, `{"data":{"data":null,"metadata":{"deletion_time":"2026-12-23T00:00:00Z","version":1}}}`},
				"GET /v1/secret/data/empty": {200, `{"data":{"data":{},"metadata":{"version":1}}}`},
			},
			want:        map[string]map[string]string{"secret/empty": {}},
			wantVersion: 2,
			wantSkipped: []string{"secret/gone"},
		},
		{
			name:    "v1 mount with a folder",
			mount:   "kv/",
			options: map[string]string{"version": "1"},
			routes: map[string]reply{
				"LIST /v1/kv":         {200, `{"data":{"keys":["app","team/"]}}`},
				"LIST /v1/kv/team":    {200, `{"data":{"keys":["api"]}}`},
				"GET /v1/kv/app":      {200, `{"data":{"pass":"x"}}`},
				"GET /v1/kv/team/api": {200, `{"data":{"token":"abc"}}`},
			},
			want: map[string]map[string]string{
				"kv/app":      {"pass": `"x"`},
				"kv/team/api": {"token": `"abc"`},
			},
			wantVersion: 1,
		},
		{
			name:        "empty v1 mount",
			mount:       "kv/",
			routes:      map[string]reply{},
			want:        map[string]map[string]string{},
			wantVersion: 1,
		},
		{
			name:        "empty v2 mount",
			mount:       "secret/",
			options:     v2,
			routes:      map[string]reply{},
			want:        map[string]map[string]string{},
			wantVersion: 2,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			client, _ := fakeVault(t, tt.routes)
			out := DumpKvMount(client, tt.mount, &vault.MountOutput{Type: "kv", Options: tt.options})

			// --recreate-mounts creates the mount with this version
			if out.Version != tt.wantVersion {
				t.Errorf("version: got %d, want %d", out.Version, tt.wantVersion)
			}

			if !reflect.DeepEqual(out.Skipped, tt.wantSkipped) {
				t.Errorf("skipped: got %v, want %v", out.Skipped, tt.wantSkipped)
			}

			got := map[string]map[string]string{}
			for _, p := range out.Paths {
				got[p.Path] = map[string]string{}
				for _, s := range p.Secrets {
					sec := s.(KvSecretDump)
					v, _ := json.Marshal(sec.Value)
					got[p.Path][sec.Key] = string(v)
				}
			}
			if !reflect.DeepEqual(got, tt.want) {
				t.Errorf("dumped secrets\n got: %v\nwant: %v", got, tt.want)
			}
		})
	}
}

func TestRestoreKvPathKeepsNonStringValues(t *testing.T) {
	client, writes := fakeVault(t, map[string]reply{
		"PUT /v1/apps/prod/data/db": {200, `{"data":{"version":1}}`},
	})

	RestoreKvPath(client, "apps/prod/", "apps/prod/db", true, []map[string]interface{}{
		{"key": "user", "value": "app"},
		{"key": "port", "value": json.Number("5432")},
	}, nil)

	got, _ := writes.Load("/v1/apps/prod/data/db")
	if want := `{"data":{"port":5432,"user":"app"}}`; got != want {
		t.Errorf("v2 write body\n got: %v\nwant: %s", got, want)
	}
}

func TestRestoreKvMountReportsFailedV1WriteWithoutRetryUnderData(t *testing.T) {
	client, writes := fakeVault(t, map[string]reply{
		"PUT /v1/kv/app":      {500, `{"errors":["internal error"]}`},
		"PUT /v1/kv/data/app": {204, ``}, // a v1 mount accepts any path
	})

	failed := RestoreKvMount(client, "kv/", map[string]string{"version": "1"}, []core.PathDump{
		{Path: "kv/app", Secrets: []interface{}{map[string]interface{}{"key": "pass", "value": "x"}}},
	}, nil)

	if !reflect.DeepEqual(failed, []string{"kv/app"}) {
		t.Errorf("a failed write must be returned so restore can exit 1, got %v", failed)
	}
	if got, ok := writes.Load("/v1/kv/data/app"); ok {
		t.Errorf("wrote a stray secret at kv/data/app: %v", got)
	}
}

func TestRestoreKvMountDryRun(t *testing.T) {
	const same, other = `{"port":5432,"user":"app"}`, `{"port":5433,"user":"app"}`
	v1, v2 := map[string]string{"version": "1"}, map[string]string{"version": "2"}
	tests := []struct {
		name     string
		options  map[string]string
		route    string
		reply    reply
		newMount bool
		want     core.Plan
		failed   []string
	}{
		{name: "v1 absent", options: v1, want: core.Plan{Create: 1}},
		{name: "v1 same", options: v1, route: "GET /v1/kv/app", reply: reply{200, `{"data":` + same + `}`}, want: core.Plan{Unchanged: 1}},
		{name: "v1 different", options: v1, route: "GET /v1/kv/app", reply: reply{200, `{"data":` + other + `}`}, want: core.Plan{Overwrite: 1}},
		{name: "v2 absent", options: v2, want: core.Plan{Create: 1}},
		{name: "v2 same", options: v2, route: "GET /v1/kv/data/app", reply: reply{200, `{"data":{"data":` + same + `}}`}, want: core.Plan{Unchanged: 1}},
		{name: "v2 different", options: v2, route: "GET /v1/kv/data/app", reply: reply{200, `{"data":{"data":` + other + `}}`}, want: core.Plan{Overwrite: 1}},
		{name: "v2 latest version deleted", options: v2, route: "GET /v1/kv/data/app", reply: reply{404, `{"data":{"data":null,"metadata":{"version":1}}}`}, want: core.Plan{Create: 1}},
		{name: "not readable", options: v2, route: "GET /v1/kv/data/app", reply: reply{403, `{"errors":["permission denied"]}`}, failed: []string{"kv/app"}},
		// the mount does not exist yet, so whatever answers there is not it
		{name: "new mount", options: v1, route: "GET /v1/kv/app", reply: reply{200, `{"data":` + other + `}`}, newMount: true, want: core.Plan{Create: 1, NewMount: true}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			client, writes := fakeVault(t, map[string]reply{tt.route: tt.reply})
			plan := core.Plan{NewMount: tt.newMount}
			failed := RestoreKvMount(client, "kv/", tt.options, []core.PathDump{{Path: "kv/app", Secrets: []interface{}{
				map[string]interface{}{"key": "user", "value": "app"},
				map[string]interface{}{"key": "port", "value": json.Number("5432")},
			}}}, &plan)

			if plan != tt.want {
				t.Errorf("plan: got %+v, want %+v", plan, tt.want)
			}
			if !reflect.DeepEqual(failed, tt.failed) {
				t.Errorf("failed: got %v, want %v", failed, tt.failed)
			}
			writes.Range(func(path, body any) bool {
				t.Errorf("a dry run wrote to %v: %v", path, body)
				return true
			})
		})
	}
}

func TestRestoreKvPathSendsTheVersionWhenVaultRequiresIt(t *testing.T) {
	const denied = `{"errors":["permission denied"]}`
	tests := []struct {
		name    string
		current reply // to reading the secret
		want    string
	}{
		{"existing secret", reply{200, `{"data":{"data":{"a":"b"},"metadata":{"version":3}}}`}, `{"data":{"user":"app"},"options":{"cas":3}}`},
		{"latest version deleted", reply{404, `{"data":{"data":null,"metadata":{"version":2}}}`}, `{"data":{"user":"app"},"options":{"cas":2}}`},
		{"absent", reply{404, `{"errors":[]}`}, `{"data":{"user":"app"},"options":{"cas":0}}`},
		{"not readable", reply{403, denied}, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var written string
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				rep := tt.current
				if r.Method == http.MethodPut {
					body, _ := io.ReadAll(r.Body)
					rep = reply{400, `{"errors":["check-and-set parameter required for this call"]}`}
					if strings.Contains(string(body), `"cas"`) {
						written = string(body)
						rep = reply{200, `{"data":{"version":4}}`}
					}
				}
				w.WriteHeader(rep.code)
				io.WriteString(w, rep.body)
			}))
			defer srv.Close()
			client, err := vault.NewClient(&vault.Config{Address: srv.URL})
			if err != nil {
				t.Fatal(err)
			}

			err = RestoreKvPath(client, "secret/", "secret/db", true, []map[string]interface{}{{"key": "user", "value": "app"}}, nil)
			if (err == nil) != (tt.want != "") {
				t.Errorf("err: %v", err)
			}
			if written != tt.want {
				t.Errorf("written\n got: %s\nwant: %s", written, tt.want)
			}
		})
	}
}

func TestDumpKvMountReadsOnlySelectedPaths(t *testing.T) {
	core.Paths = []string{"apps/team/", "apps/team/api", "apps/db", "other/x"}
	t.Cleanup(func() { core.Paths = nil })
	secret := reply{200, `{"data":{"data":{},"metadata":{"version":1}}}`}
	client, _ := fakeVault(t, map[string]reply{
		"LIST /v1/apps/metadata":      {500, `{"errors":["listed the whole mount"]}`},
		"LIST /v1/apps/metadata/team": {200, `{"data":{"keys":["api","web"]}}`},
		"GET /v1/apps/data/team/api":  secret,
		"GET /v1/apps/data/team/web":  secret,
		"GET /v1/apps/data/db":        secret,
	})
	out := DumpKvMount(client, "apps/", &vault.MountOutput{Type: "kv", Options: map[string]string{"version": "2"}})
	var got []string
	for _, p := range out.Paths {
		got = append(got, p.Path)
	}
	if want := []string{"apps/db", "apps/team/api", "apps/team/web"}; !reflect.DeepEqual(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
}
