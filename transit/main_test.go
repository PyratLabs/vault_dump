package transit

import (
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"testing"

	"github.com/PyratLabs/vault_dump/core"
	hclog "github.com/hashicorp/go-hclog"
	vault "github.com/hashicorp/vault/api"
)

func init() { core.Logger = hclog.NewNullLogger() }

// Dumps made up to v0.5.0 list keys that do not allow backups, without content.
func TestRestoreTransitMountReportsKeysWithoutBackup(t *testing.T) {
	failed, skipped := RestoreTransitMount(nil, "transit/", []core.PathDump{{Path: "k1"}}, nil)
	if len(failed) != 0 || !reflect.DeepEqual(skipped, []string{"transit/k1"}) {
		t.Errorf("got failed %v, skipped %v", failed, skipped)
	}
}

func TestRestoreTransitMountDryRun(t *testing.T) {
	tests := []struct {
		name     string
		code     int
		body     string
		newMount bool
		want     core.Plan
		failed   []string
	}{
		{name: "absent", code: 404, body: `{"errors":[]}`, want: core.Plan{Create: 1}},
		{name: "exists", code: 200, body: `{"data":{"name":"k1"}}`, failed: []string{"transit/k1"}},
		{name: "not readable", code: 403, body: `{"errors":["permission denied"]}`, failed: []string{"transit/k1"}},
		{name: "new mount", code: 403, body: `{"errors":["permission denied"]}`, newMount: true, want: core.Plan{Create: 1, NewMount: true}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodGet {
					t.Errorf("a dry run sent %s %s", r.Method, r.URL.Path)
				}
				w.WriteHeader(tt.code)
				io.WriteString(w, tt.body)
			}))
			defer srv.Close()
			client, err := vault.NewClient(&vault.Config{Address: srv.URL})
			if err != nil {
				t.Fatal(err)
			}

			plan := core.Plan{NewMount: tt.newMount}
			failed, _ := RestoreTransitMount(client, "transit/", []core.PathDump{
				{Path: "k1", Secrets: []interface{}{map[string]interface{}{"backup": "x"}}},
			}, &plan)
			if plan != tt.want || !reflect.DeepEqual(failed, tt.failed) {
				t.Errorf("got %+v, failed %v; want %+v, failed %v", plan, failed, tt.want, tt.failed)
			}
		})
	}
}
