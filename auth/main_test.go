package auth

import (
	"encoding/json"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/PyratLabs/vault_dump/core"
	hclog "github.com/hashicorp/go-hclog"
	vault "github.com/hashicorp/vault/api"
)

func init() { core.Logger = hclog.NewNullLogger() }

type object = map[string]any

// server is a Vault with login methods. It keeps what is written, except for the
// setting "unknown", and as Vault does it says nothing about that.
type server struct {
	methods object // by path, without auth/
	data    map[string]object
	denied  []string
	writes  []string
	calls   int
}

func (s *server) client(t *testing.T) *vault.Client {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.calls++
		path := strings.TrimPrefix(r.URL.Path, "/v1/")
		reply := func(data any) { json.NewEncoder(w).Encode(object{"data": data}) }
		var body object
		json.NewDecoder(r.Body).Decode(&body)
		switch {
		case slices.Contains(s.denied, path):
			w.WriteHeader(403)
			io.WriteString(w, `{"errors":["permission denied"]}`)
		case r.URL.Query().Get("list") == "true":
			var names []string
			for p := range s.data {
				if name, ok := strings.CutPrefix(p, path+"/"); ok && !strings.Contains(name, "/") {
					names = append(names, name)
				}
			}
			if names == nil {
				w.WriteHeader(404)
				return
			}
			slices.Sort(names)
			reply(object{"keys": names})
		case r.Method != http.MethodGet:
			s.writes = append(s.writes, path)
			if name, ok := strings.CutPrefix(path, "sys/auth/"); ok {
				s.methods[strings.TrimSuffix(name, "/")+"/"] = object{"type": body["type"], "accessor": "new_" + name}
			} else {
				delete(body, "unknown")
				if id, ok := body["role_id"]; ok {
					s.data[path+"/role-id"] = object{"role_id": id}
					delete(body, "role_id")
				}
				s.data[path] = body
			}
			w.WriteHeader(204)
		case path == "sys/auth":
			reply(s.methods)
		case s.data[path] == nil:
			w.WriteHeader(404)
			io.WriteString(w, `{"errors":[]}`)
		default:
			reply(s.data[path])
		}
	}))
	t.Cleanup(srv.Close)
	client, err := vault.NewClient(&vault.Config{Address: srv.URL})
	if err != nil {
		t.Fatal(err)
	}
	return client
}

func source() *server {
	return &server{
		methods: object{
			"token/":   object{"type": "token", "accessor": "auth_token_1"},
			"approle/": object{"type": "approle", "accessor": "auth_approle_1"},
			"k8s/":     object{"type": "kubernetes", "accessor": "auth_kubernetes_1"},
			"ldap/":    object{"type": "ldap", "accessor": "auth_ldap_1"},
		},
		data: map[string]object{
			"auth/approle/role/app":         {"bind_secret_id": true, "token_policies": []string{"p"}},
			"auth/approle/role/app/role-id": {"role_id": "id-1"},
			"auth/k8s/config":               {"kubernetes_host": "https://k8s", "token_reviewer_jwt_set": true},
			"auth/k8s/role/web":             {"bound_service_account_names": []string{"web"}},
		},
	}
}

func setPaths(t *testing.T, paths ...string) {
	core.Paths = paths
	t.Cleanup(func() { core.Paths = nil })
}

func pathsOf(methods []core.MountDump) (paths []string) {
	for _, m := range methods {
		for _, p := range m.Paths {
			paths = append(paths, p.Path)
		}
	}
	return paths
}

func TestDump(t *testing.T) {
	const app, config, web = "auth/approle/role/app", "auth/k8s/config", "auth/k8s/role/web"
	for name, tt := range map[string]struct {
		paths, denied, want, skipped []string
	}{
		"everything":                      {want: []string{app, config, web}, skipped: []string{"auth/ldap/"}},
		"no access to login methods":      {denied: []string{"sys/auth"}, skipped: []string{"auth/"}},
		"not allowed to list or read":     {denied: []string{"auth/approle/role", config}, want: []string{web}, skipped: []string{"auth/approle/role/", config, "auth/ldap/"}},
		"role without its role_id":        {denied: []string{app + "/role-id"}, want: []string{config, web}, skipped: []string{app, "auth/ldap/"}},
		"one role needs no list":          {paths: []string{web}, denied: []string{"auth/k8s/role"}, want: []string{web}},
		"only the settings":               {paths: []string{config}, denied: []string{"auth/k8s/role"}, want: []string{config}},
		"one method":                      {paths: []string{"auth/k8s/"}, want: []string{config, web}},
		"a role that does not exist":      {paths: []string{"auth/k8s/role/nope"}},
		"only secrets":                    {paths: []string{"apps/"}},
		"only policies, without sys/auth": {paths: []string{"sys/policies/acl/"}, denied: []string{"sys/auth"}},
	} {
		t.Run(name, func(t *testing.T) {
			setPaths(t, tt.paths...)
			s := source()
			s.denied = tt.denied
			methods, _, skipped := Dump(s.client(t))
			slices.Sort(skipped)
			if got := pathsOf(methods); !slices.Equal(got, tt.want) || !slices.Equal(skipped, tt.skipped) {
				t.Errorf("got %v, skipped %v; want %v, skipped %v", got, skipped, tt.want, tt.skipped)
			}
		})
	}
}

func TestDumpContent(t *testing.T) {
	methods, accessors, _ := Dump(source().client(t))
	if len(methods) != 2 || methods[0].Mount != "auth/approle/" || methods[0].Type != "approle" {
		t.Fatalf("methods: %+v", methods)
	}
	if role := methods[0].Paths[0].Secrets[0].(object); role["role_id"] != "id-1" || role["bind_secret_id"] != true {
		t.Errorf("role: %v", role)
	}
	want := map[string]string{"auth_token_1": "auth/token/", "auth_approle_1": "auth/approle/", "auth_kubernetes_1": "auth/k8s/", "auth_ldap_1": "auth/ldap/"}
	if !maps.Equal(accessors, want) {
		t.Errorf("accessors: %v", accessors)
	}
	if n := CountRoles(methods); n != 2 {
		t.Errorf("CountRoles: %d, want 2", n)
	}

	none := &server{methods: object{"token/": object{"type": "token"}}}
	if methods, _, _ := Dump(none.client(t)); methods == nil {
		t.Error("no login methods should be an empty list: nil means not recorded")
	}
}

func empty() *server {
	return &server{methods: object{"token/": object{"type": "token"}}, data: map[string]object{}}
}

func TestRestore(t *testing.T) {
	const app, config, web = "auth/approle/role/app", "auth/k8s/config", "auth/k8s/role/web"
	allTodo := []string{"secret_id for " + app, "token_reviewer_jwt in " + config}
	for name, tt := range map[string]struct {
		target               func(*server)
		change               func(role object) // of the approle role in the dump
		plan, wantPlan       *core.Plan
		writes, failed, todo []string
		roles                int
	}{
		"empty server": {writes: []string{"sys/auth/approle", app, "sys/auth/k8s", config, web}, todo: allTodo, roles: 2},
		"dry run":      {plan: &core.Plan{}, wantPlan: &core.Plan{Create: 3}, todo: allTodo},
		"existing ones are kept": {target: func(s *server) {
			s.methods["approle/"] = object{"type": "approle"}
			s.data[app] = object{"bind_secret_id": true, "token_policies": []string{"other"}}
			s.methods["k8s/"] = object{"type": "kubernetes"}
			s.data[config] = object{"kubernetes_host": "https://other"}
		}, writes: []string{web}, roles: 1},
		"unchanged": {target: func(s *server) { *s = *source() }, plan: &core.Plan{}, wantPlan: &core.Plan{Unchanged: 3}},
		"another type is in the way": {target: func(s *server) { s.methods["approle/"] = object{"type": "userpass"} },
			writes: []string{"sys/auth/k8s", config, web}, failed: []string{"auth/approle/"}, todo: allTodo[1:], roles: 1},
		"a setting the server drops": {change: func(role object) { role["unknown"] = "10.0.0.0/8" },
			writes: []string{"sys/auth/approle", app, "sys/auth/k8s", config, web}, failed: []string{app}, todo: allTodo, roles: 1},
		"a dropped setting is still a difference the next time": {target: func(s *server) { *s = *source() }, change: func(role object) { role["unknown"] = "10.0.0.0/8" },
			plan: &core.Plan{}, wantPlan: &core.Plan{Unchanged: 2}},
		"an empty setting the server drops": {change: func(role object) { role["unknown"] = []any{} },
			writes: []string{"sys/auth/approle", app, "sys/auth/k8s", config, web}, todo: allTodo, roles: 2},
		"no access to login methods": {target: func(s *server) { s.denied = []string{"sys/auth"} }, failed: []string{"auth/"}},
	} {
		t.Run(name, func(t *testing.T) {
			methods, _, _ := Dump(source().client(t))
			if tt.change != nil {
				tt.change(methods[0].Paths[0].Secrets[0].(object))
			}
			s := empty()
			if tt.target != nil {
				tt.target(s)
			}
			roles, failed, todo := Restore(s.client(t), methods, tt.plan)
			if !slices.Equal(s.writes, tt.writes) {
				t.Errorf("wrote %v, want %v", s.writes, tt.writes)
			}
			if !slices.Equal(failed, tt.failed) || !slices.Equal(todo, tt.todo) || roles != tt.roles {
				t.Errorf("roles %d, failed %v, todo %v; want %d, %v, %v", roles, failed, todo, tt.roles, tt.failed, tt.todo)
			}
			if !reflect.DeepEqual(tt.plan, tt.wantPlan) {
				t.Errorf("plan: got %+v, want %+v", tt.plan, tt.wantPlan)
			}
		})
	}
}

func TestRestoreKeepsRoleID(t *testing.T) {
	methods, _, _ := Dump(source().client(t))
	s := empty()
	Restore(s.client(t), methods, nil)
	if got := s.data["auth/approle/role/app/role-id"]["role_id"]; got != "id-1" {
		t.Errorf("role_id is %v, want id-1", got)
	}
	if _, ok := s.data["auth/k8s/config"]["token_reviewer_jwt_set"]; ok {
		t.Error("token_reviewer_jwt_set is not a setting, but it was written")
	}
}

func TestSettings(t *testing.T) {
	// a role made with the old names has both, and Vault drops the old ones when it gets both
	got := settings(object{"policies": []any{"p"}, "token_policies": []any{"p"}, "ttl": 60, "token_reviewer_jwt_set": true})
	if !reflect.DeepEqual(got, object{"token_policies": []any{"p"}, "ttl": 60}) {
		t.Errorf("got %v", got)
	}
}
