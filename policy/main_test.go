package policy

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"

	"github.com/PyratLabs/vault_dump/core"
	hclog "github.com/hashicorp/go-hclog"
	vault "github.com/hashicorp/vault/api"
)

func init() { core.Logger = hclog.NewNullLogger() }

// fakeVault has the policies in have; "denied" cannot be read and, with noList,
// they cannot be listed. It returns the policies that are written.
func fakeVault(t *testing.T, have map[string]string, noList bool) (*vault.Client, map[string]string) {
	written := map[string]string{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		name := strings.TrimPrefix(r.URL.Path, "/v1/sys/policies/acl/")
		reply := func(data map[string]any) { json.NewEncoder(w).Encode(map[string]any{"data": data}) }
		deny := func() { w.WriteHeader(403); io.WriteString(w, `{"errors":["permission denied"]}`) }
		text, exists := have[name]
		switch {
		case r.URL.Query().Get("list") == "true" && noList, name == "denied":
			deny()
		case r.URL.Query().Get("list") == "true":
			reply(map[string]any{"keys": []string{"default", "denied", "team/app", "root"}})
		case r.Method == http.MethodPut:
			var body struct{ Policy string }
			json.NewDecoder(r.Body).Decode(&body)
			written[name] = body.Policy
			w.WriteHeader(204)
		case !exists:
			w.WriteHeader(404)
			io.WriteString(w, `{"errors":[]}`)
		default:
			reply(map[string]any{"name": name, "policy": text})
		}
	}))
	t.Cleanup(srv.Close)
	client, err := vault.NewClient(&vault.Config{Address: srv.URL})
	if err != nil {
		t.Fatal(err)
	}
	return client, written
}

func TestDump(t *testing.T) {
	def, app := core.Policy{Name: "default", Policy: "# d\n"}, core.Policy{Name: "team/app", Policy: "# a\n"}
	tests := []struct {
		name    string
		paths   []string
		noList  bool
		want    []core.Policy
		skipped []string
	}{
		{name: "everything but root", want: []core.Policy{def, app}, skipped: []string{"sys/policies/acl/denied"}},
		{name: "not allowed to list", noList: true, skipped: []string{"sys/policies/acl/"}},
		{name: "one needs no list", paths: []string{"sys/policies/acl/team/app"}, noList: true, want: []core.Policy{app}},
		{name: "a folder in the names", paths: []string{"sys/policies/acl/team/"}, want: []core.Policy{app}},
		{name: "only secrets selected", paths: []string{"apps/"}, noList: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			core.Paths = tt.paths
			t.Cleanup(func() { core.Paths = nil })
			client, _ := fakeVault(t, map[string]string{"default": "# d\n", "team/app": "# a\n", "root": ""}, tt.noList)
			got, skipped := Dump(client)
			if !reflect.DeepEqual(got, tt.want) || !reflect.DeepEqual(skipped, tt.skipped) {
				t.Errorf("got %v, skipped %v; want %v, skipped %v", got, skipped, tt.want, tt.skipped)
			}
		})
	}
}

func TestRestore(t *testing.T) {
	policies := []core.Policy{{Name: "new", Policy: "n"}, {Name: "same", Policy: "s"}, {Name: "changed", Policy: "c"}, {Name: "denied", Policy: "d"}}
	tests := []struct {
		name      string
		overwrite bool
		plan      *core.Plan
		written   map[string]string
		count     int
		wantPlan  *core.Plan
	}{
		{name: "keeps existing ones", written: map[string]string{"new": "n"}, count: 1},
		{name: "overwrite", overwrite: true, written: map[string]string{"new": "n", "changed": "c"}, count: 2},
		{name: "dry run", plan: &core.Plan{}, written: map[string]string{}, wantPlan: &core.Plan{Create: 1, Unchanged: 1}},
		{name: "dry run, overwrite", overwrite: true, plan: &core.Plan{}, written: map[string]string{}, wantPlan: &core.Plan{Create: 1, Overwrite: 1, Unchanged: 1}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			client, written := fakeVault(t, map[string]string{"same": "s", "changed": "other"}, false)
			count, failed := Restore(client, policies, tt.overwrite, tt.plan)
			if !reflect.DeepEqual(written, tt.written) || count != tt.count {
				t.Errorf("wrote %v, count %d; want %v, %d", written, count, tt.written, tt.count)
			}
			if !reflect.DeepEqual(failed, []string{"sys/policies/acl/denied"}) {
				t.Errorf("failed: %v", failed)
			}
			if !reflect.DeepEqual(tt.plan, tt.wantPlan) {
				t.Errorf("plan: got %+v, want %+v", tt.plan, tt.wantPlan)
			}
		})
	}
}
