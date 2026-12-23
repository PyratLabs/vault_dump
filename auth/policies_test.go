package auth

import (
	"testing"

	"github.com/PyratLabs/vault_dump/core"
)

func TestUpdatePolicies(t *testing.T) {
	text := func(id string) string { return `path "a/{{identity.entity.aliases.` + id + `.name}}" {}` }
	accessors := map[string]string{"auth_kubernetes_1": "auth/k8s/", "auth_approle_1": "auth/approle/", "auth_ldap_1": "auth/ldap/"}
	for name, tt := range map[string]struct {
		in, want string
		planned  []core.MountDump
		noCalls  bool
	}{
		"no ID, no access needed": {in: `path "a" {}`, want: `path "a" {}`, noCalls: true},
		"replaced":                {in: text("auth_kubernetes_1"), want: text("auth_approle_1")},
		"the new IDs swapped":     {in: text("auth_kubernetes_1") + text("auth_approle_1"), want: text("auth_approle_1") + text("auth_kubernetes_1")},
		"method is not there":     {in: text("auth_ldap_1"), want: text("auth_ldap_1")},
		"not in the dump":         {in: text("auth_oidc_9"), want: text("auth_oidc_9")},
		"dry run, method follows": {in: text("auth_ldap_1"), want: text("auth_ldap_1"), planned: []core.MountDump{{Mount: "auth/ldap/"}}},
	} {
		t.Run(name, func(t *testing.T) {
			s := &server{methods: object{
				"k8s/":     object{"type": "kubernetes", "accessor": "auth_approle_1"},
				"approle/": object{"type": "approle", "accessor": "auth_kubernetes_1"},
			}}
			in := []core.Policy{{Name: "p", Policy: tt.in}}
			got := UpdatePolicies(s.client(t), in, accessors, tt.planned)
			if got[0].Policy != tt.want || got[0].Name != "p" {
				t.Errorf("got %+v, want %s", got[0], tt.want)
			}
			if in[0].Policy != tt.in {
				t.Error("the policy in the dump was changed")
			}
			if tt.noCalls && s.calls > 0 {
				t.Error("asked the server for login methods without needing them")
			}
		})
	}
}
