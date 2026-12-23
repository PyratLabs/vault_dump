//go:build e2e

package e2e

import (
	"encoding/pem"
	"fmt"
	"net/http/httptest"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	vault "github.com/hashicorp/vault/api"
)

func TestLogins(t *testing.T) {
	client, bin := setup(t)
	const app, config, web = "auth/e2e-approle/role/app", "auth/e2e-k8s/config", "auth/e2e-k8s/role/web"
	const policyPath = "sys/policies/acl/e2e-login"

	removeLogins := func() {
		client.Sys().DisableAuth("e2e-approle")
		client.Sys().DisableAuth("e2e-k8s")
		client.Sys().DeletePolicy("e2e-login")
	}
	cleanup := func() {
		removeLogins()
		client.Sys().DisableAuth("e2e-userpass")
		client.Sys().Unmount("e2e-logins")
	}
	cleanup() // leftovers from an earlier failed run
	t.Cleanup(cleanup)

	accessor := func() string {
		t.Helper()
		all, err := client.Sys().ListAuth()
		must(t, err)
		if all["e2e-approle/"] == nil {
			return ""
		}
		return all["e2e-approle/"].Accessor
	}
	login := func(roleID, secretID any) (*vault.Client, error) {
		s, err := client.Logical().Write("auth/e2e-approle/login", map[string]interface{}{"role_id": roleID, "secret_id": secretID})
		if err != nil {
			return nil, err
		}
		c, err := client.Clone()
		must(t, err)
		c.SetToken(s.Auth.ClientToken)
		return c, nil
	}

	must(t, client.Sys().Mount("e2e-logins", &vault.MountInput{Type: "kv", Options: map[string]string{"version": "1"}}))
	must(t, client.Sys().EnableAuthWithOptions("e2e-approle", &vault.EnableAuthOptions{Type: "approle", Description: "apps",
		Config: vault.MountConfigInput{DefaultLeaseTTL: "1h", MaxLeaseTTL: "2h"}}))
	must(t, client.Sys().EnableAuthWithOptions("e2e-k8s", &vault.EnableAuthOptions{Type: "kubernetes"}))
	must(t, client.Sys().EnableAuthWithOptions("e2e-userpass", &vault.EnableAuthOptions{Type: "userpass"}))
	write(t, client, app, map[string]interface{}{"token_policies": "e2e-login", "token_ttl": "30m", "secret_id_ttl": "24h", "secret_id_bound_cidrs": "0.0.0.0/0", "token_bound_cidrs": "0.0.0.0/0"})
	write(t, client, "auth/e2e-approle/role/old-names", map[string]interface{}{"policies": "e2e-login", "period": "10m", "bind_secret_id": false, "secret_id_bound_cidrs": "10.0.0.0/8", "token_bound_cidrs": "10.0.0.0/8"})
	k8s := httptest.NewTLSServer(nil) // only for a certificate: OpenBao wants one here
	k8s.Close()
	ca := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: k8s.Certificate().Raw}))
	write(t, client, config, map[string]interface{}{"kubernetes_host": "https://k8s.example.com:6443", "kubernetes_ca_cert": ca, "disable_local_ca_jwt": true, "token_reviewer_jwt": "eyJhbGciOiJub25lIn0.eyJhIjoxfQ.x"})
	write(t, client, web, map[string]interface{}{"bound_service_account_names": "web,api", "bound_service_account_namespaces": "prod",
		"token_policies": "e2e-login", "audience": "vault"})
	roleID := read(t, client, app+"/role-id").Data["role_id"]
	// AppRole uses the role_id as the name of the app: it can read this one secret
	secretPath := fmt.Sprintf("e2e-logins/%s", roleID)
	write(t, client, secretPath, map[string]interface{}{"value": "for the app"})
	secretID := write(t, client, app+"/secret-id", nil).Data["secret_id"]
	rules := func(accessor string) string {
		return fmt.Sprintf("path \"e2e-logins/{{identity.entity.aliases.%s.name}}\" {\n  capabilities = [\"read\"]\n}\n", accessor)
	}
	oldAccessor := accessor()
	must(t, client.Sys().PutPolicy("e2e-login", rules(oldAccessor)))
	before := map[string]map[string]interface{}{}
	for _, p := range []string{app, "auth/e2e-approle/role/old-names", web, config} {
		before[p] = read(t, client, p).Data
	}

	dir := t.TempDir()
	dump, unsigned := filepath.Join(dir, "dump"), filepath.Join(dir, "unsigned")
	out := run(t, bin, "dump", "-k", "../test/jsmith.pub", "--sign-key", "../test/jsmith.asc", "-p", passphrase, "-f", dump)
	assertContains(t, out, "logins=3", "auth/e2e-userpass/")
	run(t, bin, "dump", "-k", "../test/jsmith.pub", "-f", unsigned)
	out = run(t, bin, "inspect", "-k", "../test/jsmith.asc", "-p", passphrase, "-f", dump)
	assertContains(t, out, "2 login methods", "auth/e2e-approle/ (approle, 2 roles)\n  "+app+"\n", "auth/e2e-k8s/ (kubernetes, 1 role)\n  "+config+"\n  "+web+"\n")
	if strings.Contains(out, "k8s.example.com") {
		t.Errorf("inspect printed the content of a login method:\n%s", out)
	}

	restore := func(file string, args ...string) (string, error) {
		args = append([]string{"restore", "-k", "../test/jsmith.asc", "-p", passphrase, "-f", file}, args...)
		out, err := exec.Command(bin, args...).CombinedOutput()
		t.Logf("%v:\n%s", args, out)
		return string(out), err
	}
	verify := []string{"--verify-key", "../test/jsmith.pub", "--path", "auth/", "--path", policyPath}
	both := append(verify, "--restore-auth", "--restore-policies")

	removeLogins()
	if out, err := restore(unsigned, "--restore-auth"); err == nil || strings.Contains(out, "connected to vault") {
		t.Errorf("--restore-auth with an unsigned dump should be refused before using Vault, got %v", err)
	}
	if _, err := restore(dump, append(verify, "--restore-policies")...); err == nil {
		t.Error("selecting login methods without --restore-auth exited 0")
	}
	if out, err := restore(dump, append(both, "--dry-run")...); err != nil {
		t.Errorf("dry run: %v", err)
	} else {
		assertContains(t, out, "would create login method: path=auth/e2e-approle/", "path="+web, "secret_id for "+app, "policy would get the ID", "create=5 ")
	}
	if accessor() != "" {
		t.Error("a dry run created a login method")
	}

	out, err := restore(dump, both...)
	if err != nil {
		t.Fatalf("restoring login methods: %v", err)
	}
	assertContains(t, out, "policies=1 logins=3", "still to do by hand: secret_id for "+app, "still to do by hand: token_reviewer_jwt in "+config)
	if strings.Contains(out, "secret_id for auth/e2e-approle/role/old-names") {
		t.Error("a role that needs no secret_id is in the list of what to do")
	}
	after := map[string]map[string]interface{}{}
	for p := range before {
		after[p] = read(t, client, p).Data
	}
	before[config]["token_reviewer_jwt_set"] = false              // Vault does not give it out
	delete(before["auth/e2e-approle/role/old-names"], "policies") // now only under the new names
	delete(before["auth/e2e-approle/role/old-names"], "period")
	for p := range before {
		assertJSON(t, p, after[p], toJSON(t, before[p]))
	}
	all, err := client.Sys().ListAuth()
	must(t, err)
	if m := all["e2e-approle/"]; m.Description != "apps" || m.Config.DefaultLeaseTTL != 3600 || m.Config.MaxLeaseTTL != 7200 {
		t.Errorf("login method: %+v", m)
	}
	if accessor() == oldAccessor {
		t.Fatal("the login method has the same ID as before, so this does not test what it should")
	}
	if got, _ := client.Sys().GetPolicy("e2e-login"); got != rules(accessor()) {
		t.Errorf("policy should have the new ID %s:\n%s", accessor(), got)
	}

	// the app logs in with what it had
	if _, err := login(roleID, secretID); err == nil {
		t.Error("the old secret_id works without registering it: the list of what to do is wrong")
	}
	write(t, client, app+"/custom-secret-id", map[string]interface{}{"secret_id": secretID})
	appClient, err := login(roleID, secretID)
	must(t, err)
	if got := read(t, appClient, secretPath).Data["value"]; got != "for the app" {
		t.Errorf("the app read %v", got)
	}

	out, err = restore(dump, append(both, "--dry-run")...)
	if err != nil || strings.Contains(out, "by hand") {
		t.Errorf("a second restore should have nothing to do: %v", err)
	}
	assertContains(t, out, "create=0 overwrite=0 unchanged=5")

	write(t, client, app, map[string]interface{}{"token_policies": "other"})
	if out, err = restore(dump, both...); err != nil {
		t.Errorf("a restore over a changed role: %v", err)
	}
	assertContains(t, out, "differs from the dump, keeping it", "token_policies", "logins=0")
	assertJSON(t, "changed role", read(t, client, app).Data["token_policies"], `["other"]`)
}
