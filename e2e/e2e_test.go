//go:build e2e

// Package e2e runs the real binary through a dump and restore against a real
// Vault. `just e2e` starts a throwaway Vault for it; any dev server works with
// VAULT_ADDR and VAULT_TOKEN set.
package e2e

import (
	"encoding/base64"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"filippo.io/age"
	"github.com/PyratLabs/vault_dump/core"
	vault "github.com/hashicorp/vault/api"
)

// passphrase of test/jsmith.asc
const passphrase = "vault_dump-e2e"

var mounts = map[string]*vault.MountInput{
	"e2e-kv1": {Type: "kv", Options: map[string]string{"version": "1"},
		Local: true, SealWrap: true, ExternalEntropyAccess: true},
	"e2e/apps": {Type: "kv", Options: map[string]string{"version": "2"},
		Config: vault.MountConfigInput{DefaultLeaseTTL: "1h", MaxLeaseTTL: "2h"}},
	"e2e-transit":       {Type: "transit"},
	"e2e-transit-empty": {Type: "transit"},
}

func TestDumpRestoreRoundTrip(t *testing.T) {
	client, bin := setup(t)

	unmountAll(client) // leftovers from an earlier failed run
	for path, in := range mounts {
		must(t, client.Sys().Mount(path, in))
	}

	// the 20-digit id is on v1 because Vault's kv v2 rounds it to a float itself
	write(t, client, "e2e-kv1/team/app", map[string]interface{}{"user": "app", "port": 5432, "id": json.Number("12345678901234567890")})
	retry(t, func() error { // a new kv v2 mount refuses writes until its upgrade is done
		_, err := client.Logical().Write("e2e/apps/data/db/primary", map[string]interface{}{
			"data": map[string]interface{}{"user": "db", "port": 5432, "tls": true},
		})
		return err
	})
	// OpenBao has one more setting than Vault; here it is on for the whole mount
	_, openBao := read(t, client, "e2e/apps/config").Data["metadata_cas_required"]
	config := map[string]interface{}{"max_versions": 7, "delete_version_after": "768h"}
	settings := map[string]interface{}{
		"max_versions": 3, "cas_required": true, "custom_metadata": map[string]string{"owner": "db-team"}}
	wantConfig := `{"cas_required":false,"delete_version_after":"768h0m0s","max_versions":7}`
	if openBao {
		config["metadata_cas_required"] = true
		settings["metadata_cas"] = read(t, client, "e2e/apps/metadata/db/primary").Data["current_metadata_version"]
		wantConfig = `{"cas_required":false,"delete_version_after":"768h0m0s","max_versions":7,"metadata_cas_required":true}`
	}
	write(t, client, "e2e/apps/config", config)
	write(t, client, "e2e/apps/metadata/db/primary", settings)
	write(t, client, "e2e-transit/keys/k1", map[string]interface{}{"exportable": true, "allow_plaintext_backup": true})
	write(t, client, "e2e-transit/keys/nobackup", map[string]interface{}{})
	hello := base64.StdEncoding.EncodeToString([]byte("hello"))
	ciphertext := write(t, client, "e2e-transit/encrypt/k1", map[string]interface{}{"plaintext": hello}).Data["ciphertext"]

	const team, teamPath = "e2e-team/app", "sys/policies/acl/e2e-team/app"
	const teamRules = "# team rules\npath \"e2e/apps/*\" {\n  capabilities = [\"read\"]\n}\n"
	must(t, client.Sys().PutPolicy(team, teamRules))
	t.Cleanup(func() { client.Sys().DeletePolicy(team); client.Sys().DeletePolicy("e2e-narrow") })

	dir := t.TempDir()
	dump := filepath.Join(dir, "dump.json.asc")
	out := run(t, bin, "dump", "-k", "../test/jsmith.pub", "--sign-key", "../test/jsmith.asc", "-p", passphrase, "-f", dump)
	// no mounts= here: a dev server has a secret/ mount of its own
	assertContains(t, out, "dump summary", "secrets=2 transit_keys=1", `skipped=["e2e-transit/nobackup"]`)
	unsigned := filepath.Join(dir, "unsigned.json.asc")
	run(t, bin, "dump", "-k", "../test/jsmith.pub", "-f", unsigned)

	// the same with a passphrase-protected post-quantum age key; GPG still signs
	agePub, ageKey := ageKeyPair(t, dir)
	ageDump := filepath.Join(dir, "dump.json.age")
	run(t, bin, "dump", "-k", agePub, "--sign-key", "../test/jsmith.asc", "-p", passphrase, "-f", ageDump)
	ageUnsigned := filepath.Join(dir, "unsigned.json.age")
	run(t, bin, "dump", "-k", agePub, "-f", ageUnsigned)

	// inspect needs no Vault, and prints its report alone on stdout
	inspect := func(args ...string) (string, error) {
		cmd := exec.Command(bin, append([]string{"inspect", "-p", passphrase}, args...)...)
		cmd.Env = append(os.Environ(), "VAULT_ADDR=http://127.0.0.1:1", "VAULT_TOKEN=none")
		out, err := cmd.Output()
		return string(out), err
	}
	for name, tt := range map[string]struct {
		args      []string
		signature string
	}{
		"signed GPG dump":         {[]string{"-k", "../test/jsmith.asc", "-f", dump, "--verify-key", "../test/jsmith.pub"}, "Signature:  valid\n"},
		"unsigned GPG dump":       {[]string{"-k", "../test/jsmith.asc", "-f", unsigned}, "Signature:  not signed\n"},
		"signed age dump":         {[]string{"-k", ageKey, "-f", ageDump, "--verify-key", "../test/jsmith.pub"}, "Signature:  valid\n"},
		"signed age dump, no key": {[]string{"-k", ageKey, "-f", ageDump}, "Signature:  not checked"},
		"unsigned age dump":       {[]string{"-k", ageKey, "-f", ageUnsigned}, "Signature:  not signed\n"},
	} {
		out, err := inspect(tt.args...)
		if err != nil {
			t.Errorf("inspect %s: %v", name, err)
		}
		if !strings.HasPrefix(out, "Created: ") {
			t.Errorf("inspect %s: stdout should only have the report:\n%s", name, out)
		}
		assertContains(t, out, tt.signature, "2 secrets, 1 transit key, ", "\n  e2e/apps/db/primary\n", "\n  e2e-transit/k1\n", "\n  "+teamPath+"\n",
			"Not in this dump:\n  e2e-transit/nobackup\n")
		if strings.Contains(out, "12345678901234567890") || strings.Contains(out, "port") {
			t.Errorf("inspect %s printed secret content:\n%s", name, out)
		}
	}
	if out, err := inspect("-k", "../test/jsmith.asc", "-f", unsigned, "--verify-key", "../test/jsmith.pub"); err == nil || out != "" {
		t.Errorf("inspecting an unsigned dump with --verify-key: want exit 1 and no report, got err %v:\n%s", err, out)
	}

	// the passphrase from a file, for a GPG and an age key; never together with the flag
	passFile := filepath.Join(dir, "passphrase")
	must(t, os.WriteFile(passFile, []byte(passphrase+"\n"), 0600))
	run(t, bin, "inspect", "-k", "../test/jsmith.asc", "-f", dump, "--passphrase-file", passFile)
	run(t, bin, "inspect", "-k", ageKey, "-f", ageDump, "--passphrase-file", passFile)
	if out, err := inspect("-k", "../test/jsmith.asc", "-f", dump, "--passphrase-file", passFile); err == nil {
		t.Errorf("--passphrase and --passphrase-file together exited 0:\n%s", out)
	}
	none, err := exec.Command(bin, "inspect", "-k", "../test/jsmith.asc", "-f", dump).CombinedOutput()
	if err == nil {
		t.Errorf("a locked key without a passphrase or terminal exited 0:\n%s", none)
	}
	assertContains(t, string(none), "--passphrase-file")

	out, err = inspect("-k", "../test/jsmith.asc", "-f", dump, "--path", "e2e-transit/k1")
	must(t, err)
	assertContains(t, out, "Contents:   1 mount, 0 secrets, 1 transit key\n", "Not in this dump: nothing was skipped\n")

	// a token that may only read one folder and one transit key can dump those
	must(t, client.Sys().PutPolicy("e2e-narrow", `
		path "sys/mounts" { capabilities = ["read"] }
		path "e2e/apps/data/db/*" { capabilities = ["read"] }
		path "e2e/apps/metadata/db/*" { capabilities = ["read", "list"] }
		path "e2e-transit/keys/k1" { capabilities = ["read"] }
		path "e2e-transit/backup/k1" { capabilities = ["read"] }`))
	token, err := client.Auth().Token().Create(&vault.TokenCreateRequest{Policies: []string{"e2e-narrow"}})
	must(t, err)
	partial := filepath.Join(dir, "partial.json.asc")
	narrowDump := func(paths ...string) (string, error) {
		args := []string{"dump", "-k", "../test/jsmith.pub", "-f", partial}
		for _, p := range paths {
			args = append(args, "--path", p)
		}
		cmd := exec.Command(bin, args...)
		cmd.Env = append(os.Environ(), "VAULT_TOKEN="+token.Auth.ClientToken)
		out, err := cmd.CombinedOutput()
		return string(out), err
	}
	out, err = narrowDump("e2e/apps/db/", "e2e-transit/k1")
	if err != nil {
		t.Errorf("dumping selected paths with a narrow token: %v\n%s", err, out)
	}
	assertContains(t, out, "mounts=2 secrets=1 transit_keys=1")
	before, err := os.ReadFile(partial)
	must(t, err)
	if out, err = narrowDump("e2e/apps/db/", "e2e/apps/db/nope"); err == nil {
		t.Errorf("a --path that matches nothing exited 0:\n%s", out)
	}
	if after, _ := os.ReadFile(partial); string(after) != string(before) {
		t.Error("a --path that matches nothing replaced the dump file")
	}
	out, err = inspect("-k", "../test/jsmith.asc", "-f", partial)
	must(t, err)
	assertContains(t, out, "Only:       e2e/apps/db/, e2e-transit/k1\n", "2 mounts, 1 secret, 1 transit key\n")

	// --file - : the dump alone on stdout, and read from stdin
	piped := exec.Command(bin, "dump", "-k", "../test/jsmith.pub", "-f", "-")
	stdout, err := piped.Output()
	if err != nil || !strings.HasPrefix(string(stdout), "-----BEGIN PGP MESSAGE-----") || !strings.HasSuffix(string(stdout), "-----END PGP MESSAGE-----") {
		t.Errorf("dump to stdout: %v:\n%s", err, stdout)
	}
	if _, err := os.Stat("-"); err == nil {
		os.Remove("-")
		t.Error("dump --file - made a file called -")
	}
	for _, args := range [][]string{{"inspect"}, {"restore", "--dry-run", "--path", "e2e/apps/"}} {
		cmd := exec.Command(bin, append(args, "-k", "../test/jsmith.asc", "-p", passphrase, "-f", "-")...)
		cmd.Stdin = strings.NewReader(string(stdout))
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Errorf("%s from stdin: %v:\n%s", args[0], err, out)
		}
		// what a failed command earlier in the pipe gives
		cmd = exec.Command(bin, append(args, "-k", "../test/jsmith.asc", "-p", passphrase, "-f", "-")...)
		out, err := cmd.CombinedOutput()
		if err == nil {
			t.Errorf("%s with empty stdin exited 0:\n%s", args[0], out)
		}
		assertContains(t, string(out), "the dump is empty")
	}
	piped = exec.Command(bin, "dump", "-k", "../test/jsmith.pub", "-f", "-")
	piped.Env = append(os.Environ(), "VAULT_TOKEN=wrong")
	if stdout, err := piped.Output(); err == nil || len(stdout) != 0 {
		t.Errorf("a failed dump should exit 1 and leave stdout empty, got %v:\n%s", err, stdout)
	}

	// OpenBao's own variables, which win over Vault's
	bao := exec.Command(bin, "dump", "-k", "../test/jsmith.pub", "-f", filepath.Join(dir, "bao"))
	bao.Env = append(os.Environ(), "BAO_ADDR="+os.Getenv("VAULT_ADDR"), "BAO_TOKEN="+client.Token(), "VAULT_ADDR=http://127.0.0.1:1", "VAULT_TOKEN=wrong")
	if out, err := bao.CombinedOutput(); err != nil {
		t.Errorf("dump with BAO_ADDR and BAO_TOKEN: %v:\n%s", err, out)
	}

	// Vault refuses this token: that is not a connection
	for _, args := range [][]string{
		{"dump", "-k", "../test/jsmith.pub", "-f", filepath.Join(dir, "refused")},
		{"restore", "-k", "../test/jsmith.asc", "-p", passphrase, "-f", dump},
	} {
		cmd := exec.Command(bin, args...)
		cmd.Env = append(os.Environ(), "VAULT_TOKEN=wrong")
		out, err := cmd.CombinedOutput()
		if err == nil || strings.Contains(string(out), "connected to vault") {
			t.Errorf("%s with a wrong token: want exit 1 without \"connected to vault\", got %v:\n%s", args[0], err, out)
		}
		assertContains(t, string(out), os.Getenv("VAULT_ADDR"), "permission denied")
	}

	unmountAll(client)

	// with --verify-key an unsigned dump is refused before anything is written
	refused, err := exec.Command(bin, "restore", "-k", "../test/jsmith.asc", "-p", passphrase, "-f", unsigned,
		"--recreate-mounts", "--verify-key", "../test/jsmith.pub").CombinedOutput()
	if err == nil {
		t.Errorf("restoring an unsigned dump with --verify-key exited 0:\n%s", refused)
	}
	if m, _ := client.Sys().ListMounts(); m["e2e-kv1/"] != nil {
		t.Errorf("restoring an unsigned dump with --verify-key recreated mounts:\n%s", refused)
	}

	// without --recreate-mounts nothing of these mounts is restored: not a success
	missing, err := exec.Command(bin, "restore", "-k", "../test/jsmith.asc", "-p", passphrase, "-f", dump).CombinedOutput()
	if err == nil {
		t.Errorf("a restore that skipped missing mounts exited 0:\n%s", missing)
	}
	assertContains(t, string(missing), "--recreate-mounts", "restore summary", "failed=", "e2e-kv1/")

	out = run(t, bin, "restore", "-k", "../test/jsmith.asc", "-p", passphrase, "-f", dump, "--recreate-mounts", "--dry-run")
	assertContains(t, out, "would create mount: mount=e2e-kv1/", "would create secret: path=e2e/apps/db/primary",
		"dry run summary, nothing was written", "create=3 overwrite=0 unchanged=0")
	if m, _ := client.Sys().ListMounts(); m["e2e-kv1/"] != nil {
		t.Errorf("a dry run recreated mounts:\n%s", out)
	}

	out = run(t, bin, "restore", "-k", "../test/jsmith.asc", "-p", passphrase, "-f", dump, "--recreate-mounts",
		"--verify-key", "../test/jsmith.pub")
	assertContains(t, out, "restore summary", "secrets=2 transit_keys=1")
	if strings.Contains(out, "nobackup") {
		t.Errorf("the dump should not list a key it has no backup of:\n%s", out)
	}

	// a zero exit is not proof the writes landed, so check what is in Vault now
	assertJSON(t, "kv v1 secret", read(t, client, "e2e-kv1/team/app").Data,
		`{"id":12345678901234567890,"port":5432,"user":"app"}`)
	assertJSON(t, "kv v2 secret", read(t, client, "e2e/apps/data/db/primary").Data["data"],
		`{"port":5432,"tls":true,"user":"db"}`)

	assertJSON(t, "kv v2 mount settings", read(t, client, "e2e/apps/config").Data, wantConfig)
	metadata := read(t, client, "e2e/apps/metadata/db/primary").Data
	assertJSON(t, "kv v2 secret settings", []interface{}{metadata["max_versions"], metadata["cas_required"], metadata["custom_metadata"]},
		`[3,true,{"owner":"db-team"}]`)

	restored, err := client.Sys().ListMounts()
	must(t, err)
	if m := restored["e2e/apps/"]; m == nil || m.Options["version"] != "2" {
		t.Errorf("e2e/apps/ should be a kv v2 mount, got %+v", m)
	} else if m.Config.DefaultLeaseTTL != 3600 || m.Config.MaxLeaseTTL != 7200 {
		t.Errorf("e2e/apps/ lease TTLs: got %d/%d, want 3600/7200", m.Config.DefaultLeaseTTL, m.Config.MaxLeaseTTL)
	}
	if m := restored["e2e-transit-empty/"]; m == nil || m.Type != "transit" {
		t.Errorf("e2e-transit-empty/ should be a transit mount, got %+v", m)
	}
	if m := restored["e2e-kv1/"]; m == nil || !m.Local || !m.SealWrap || !m.ExternalEntropyAccess {
		t.Errorf("e2e-kv1/ should keep local, seal_wrap and external_entropy_access, got %+v", m)
	}

	plain := write(t, client, "e2e-transit/decrypt/k1", map[string]interface{}{"ciphertext": ciphertext})
	if got := plain.Data["plaintext"]; got != hello {
		t.Errorf("restored transit key decrypts to %v, want %s", got, hello)
	}

	// a dry run finds the changed secret and the transit key in the way, and changes nothing
	write(t, client, "e2e-kv1/team/app", map[string]interface{}{"user": "newer-value"})
	dry, err := exec.Command(bin, "restore", "-k", "../test/jsmith.asc", "-p", passphrase, "-f", dump, "--dry-run", "--debug").CombinedOutput()
	if err == nil {
		t.Errorf("a dry run that found an existing transit key exited 0:\n%s", dry)
	}
	assertContains(t, string(dry), "would overwrite secret with a different value: path=e2e-kv1/team/app",
		"create=0 overwrite=1 unchanged=1", `failed=["e2e-transit/k1"]`)
	for _, value := range []string{"newer-value", "12345678901234567890"} {
		if strings.Contains(string(dry), value) {
			t.Errorf("a dry run printed the secret value %s:\n%s", value, dry)
		}
	}
	assertJSON(t, "kv v1 secret after a dry run", read(t, client, "e2e-kv1/team/app").Data, `{"user":"newer-value"}`)
	if v := read(t, client, "e2e/apps/metadata/db/primary").Data["current_version"]; v != json.Number("1") {
		t.Errorf("a dry run wrote a new kv v2 version: %v", v)
	}

	// from here on Vault refuses a kv v2 write that does not name the version it replaces
	write(t, client, "e2e/apps/config", map[string]interface{}{"cas_required": true})

	// Vault refuses to restore a transit key that already exists: restore must say so.
	// The unsigned dump without --verify-key is how every older dump restores: it must
	// get past decryption with a warning to reach that error.
	existing, err := exec.Command(bin, "restore", "-k", "../test/jsmith.asc", "-p", passphrase, "-f", unsigned).CombinedOutput()
	if err == nil {
		t.Errorf("second restore over the existing transit key exited 0:\n%s", existing)
	}
	assertContains(t, string(existing), "already exists", "secrets=2 transit_keys=0", `failed=["e2e-transit/k1"]`)
	if v := read(t, client, "e2e/apps/metadata/db/primary").Data["current_version"]; v != json.Number("2") {
		t.Errorf("restoring with cas_required should write version 2, got %v", v)
	}
	assertContains(t, string(existing), "settings differ from the dump, keeping them", "path=e2e/apps/")
	if v := read(t, client, "e2e/apps/config").Data["cas_required"]; v != true {
		t.Errorf("restore changed the settings of an existing mount: cas_required is %v", v)
	}
	// exits 1 because of the transit key, as above
	exec.Command(bin, "restore", "-k", "../test/jsmith.asc", "-p", passphrase, "-f", dump, "--overwrite-settings").Run()
	if v := read(t, client, "e2e/apps/config").Data["cas_required"]; v != false {
		t.Errorf("--overwrite-settings did not restore the mount's settings: cas_required is %v", v)
	}

	// restore one secret: nothing else is touched, not even the settings of its mount
	write(t, client, "e2e/apps/config", map[string]interface{}{"cas_required": true})
	write(t, client, "e2e-kv1/team/app", map[string]interface{}{"user": "newer-value"})
	one := []string{"restore", "-k", "../test/jsmith.asc", "-p", passphrase, "-f", dump, "--overwrite-settings", "--path", "e2e/apps/db/primary"}
	out = run(t, bin, one...)
	assertContains(t, out, "restore summary: mounts=1 secrets=1 transit_keys=0")
	assertJSON(t, "secret that was not selected", read(t, client, "e2e-kv1/team/app").Data, `{"user":"newer-value"}`)
	if v := read(t, client, "e2e/apps/config").Data["cas_required"]; v != true {
		t.Errorf("restoring one secret changed the settings of its mount: cas_required is %v", v)
	}
	// into an empty Vault, only its mount is created, with its settings
	unmountAll(client)
	typo, err := exec.Command(bin, append(one, "--recreate-mounts", "--path", "e2e/apps/db/primry")...).CombinedOutput()
	if err == nil {
		t.Errorf("a --path that matches nothing exited 0:\n%s", typo)
	}
	if m, _ := client.Sys().ListMounts(); m["e2e/apps/"] != nil {
		t.Errorf("a --path that matches nothing did not stop the restore:\n%s", typo)
	}
	run(t, bin, append(one, "--recreate-mounts")...)
	if m, _ := client.Sys().ListMounts(); m["e2e/apps/"] == nil || m["e2e-kv1/"] != nil || m["e2e-transit/"] != nil {
		t.Errorf("want only e2e/apps/ recreated, got %v", m)
	}
	assertJSON(t, "settings of a recreated mount", read(t, client, "e2e/apps/config").Data, wantConfig)

	// policies are only restored on request, and from a dump with a verified signature
	restorePolicy := func(file string, args ...string) (string, error) {
		args = append([]string{"restore", "-k", "../test/jsmith.asc", "-p", passphrase, "-f", file, "--path", teamPath}, args...)
		out, err := exec.Command(bin, args...).CombinedOutput()
		return string(out), err
	}
	expectPolicy := func(when, want string) {
		t.Helper()
		if got, err := client.Sys().GetPolicy(team); err != nil || got != want {
			t.Errorf("%s: policy is %q (err %v), want %q", when, got, err, want)
		}
	}
	verify := []string{"--verify-key", "../test/jsmith.pub"}
	must(t, client.Sys().DeletePolicy(team))
	if out, err := restorePolicy(dump, verify...); err == nil {
		t.Errorf("selecting a policy without --restore-policies exited 0:\n%s", out)
	}
	for _, flag := range []string{"--restore-policies", "--overwrite-policies"} {
		out, err := restorePolicy(unsigned, flag)
		if err == nil || strings.Contains(out, "connected to vault") {
			t.Errorf("%s with an unsigned dump should be refused before using Vault, got %v:\n%s", flag, err, out)
		}
	}
	if out, err = restorePolicy(dump, append(verify, "--restore-policies", "--dry-run")...); err != nil {
		t.Errorf("dry run of a policy: %v:\n%s", err, out)
	}
	assertContains(t, out, "would create policy: path="+teamPath, "create=1 overwrite=0 unchanged=0")
	expectPolicy("refused restores and a dry run", "")
	if out, err = restorePolicy(dump, append(verify, "--restore-policies")...); err != nil {
		t.Errorf("restoring a policy: %v:\n%s", err, out)
	}
	expectPolicy("--restore-policies", teamRules)
	const changed = "path \"x\" { capabilities = [\"read\"] }"
	must(t, client.Sys().PutPolicy(team, changed))
	if out, err = restorePolicy(dump, append(verify, "--restore-policies")...); err != nil {
		t.Errorf("keeping a changed policy: %v:\n%s", err, out)
	}
	assertContains(t, out, "policy differs from the dump, keeping it")
	expectPolicy("--restore-policies over a changed policy", changed)
	if out, err = restorePolicy(dump, append(verify, "--overwrite-policies")...); err != nil {
		t.Errorf("replacing a policy: %v:\n%s", err, out)
	}
	expectPolicy("--overwrite-policies", teamRules)

	// a mount of another type is in the way: do not write secrets into it
	unmountAll(client)
	must(t, client.Sys().Mount("e2e-kv1", &vault.MountInput{Type: "transit"}))
	for _, extra := range []string{"--dry-run", "--recreate-mounts=false"} {
		wrong, err := exec.Command(bin, "restore", "-k", "../test/jsmith.asc", "-p", passphrase, "-f", dump, extra).CombinedOutput()
		if err == nil {
			t.Errorf("restoring kv secrets into a transit mount exited 0:\n%s", wrong)
		}
		assertContains(t, string(wrong), "mount has another type", `"e2e-kv1/"`)
	}

	unmountAll(client)
	for name, args := range map[string][]string{
		"unsigned age dump with --verify-key": {"-k", ageKey, "-f", ageUnsigned, "--verify-key", "../test/jsmith.pub"},
		"age dump with a GPG key":             {"-k", "../test/jsmith.asc", "-f", ageDump},
		"GPG dump with an age key":            {"-k", ageKey, "-f", dump},
	} {
		out, err := exec.Command(bin, append([]string{"restore", "-p", passphrase, "--recreate-mounts"}, args...)...).CombinedOutput()
		if err == nil || strings.Contains(string(out), "connected to vault") {
			t.Errorf("%s should be refused before using Vault, got err %v:\n%s", name, err, out)
		}
		if strings.Contains(string(out), "panic:") {
			t.Errorf("%s crashed:\n%s", name, out)
		}
	}
	run(t, bin, "restore", "-k", ageKey, "-p", passphrase, "-f", ageDump, "--recreate-mounts", "--verify-key", "../test/jsmith.pub")
	assertJSON(t, "kv v1 secret from age", read(t, client, "e2e-kv1/team/app").Data,
		`{"id":12345678901234567890,"port":5432,"user":"app"}`)
	assertJSON(t, "kv v2 secret from age", read(t, client, "e2e/apps/data/db/primary").Data["data"],
		`{"port":5432,"tls":true,"user":"db"}`)
}

// setup returns a client for the server and the path of a new build of vault_dump.
func setup(t *testing.T) (client *vault.Client, bin string) {
	t.Helper()
	if os.Getenv("VAULT_ADDR") == "" {
		t.Fatal("VAULT_ADDR is not set: run `just e2e`")
	}
	client, err := vault.NewClient(vault.DefaultConfig()) // reads VAULT_ADDR and VAULT_TOKEN
	must(t, err)

	bin = filepath.Join(t.TempDir(), "vault_dump")
	build := []string{"build", "-o", bin}
	if os.Getenv("GOCOVERDIR") != "" { // `just coverage`: the binary writes its coverage there
		build = append(build, "-cover", "-coverpkg=github.com/PyratLabs/vault_dump/...")
	}
	run(t, "go", append(build, "..")...)
	return client, bin
}

// ageKeyPair writes a post-quantum age key pair; the private key needs passphrase.
func ageKeyPair(t *testing.T, dir string) (public, private string) {
	t.Helper()
	id, err := age.GenerateHybridIdentity()
	must(t, err)
	lock, err := age.NewScryptRecipient(passphrase)
	must(t, err)
	locked, err := core.EncryptAge([]byte(id.String()+"\n"), []age.Recipient{lock}, nil)
	must(t, err)

	public, private = filepath.Join(dir, "age.pub"), filepath.Join(dir, "age.key")
	must(t, os.WriteFile(public, []byte(id.Recipient().String()+"\n"), 0600))
	must(t, os.WriteFile(private, []byte(locked), 0600))
	return public, private
}

func unmountAll(client *vault.Client) {
	for path := range mounts {
		client.Sys().Unmount(path) // error when it does not exist: fine
	}
}

func run(t *testing.T, name string, args ...string) string {
	t.Helper()
	out, err := exec.Command(name, args...).CombinedOutput()
	t.Logf("%s %v:\n%s", name, args[0], out)
	if err != nil {
		t.Fatalf("%s %v: %v", name, args[0], err)
	}
	return string(out)
}

func assertContains(t *testing.T, out string, want ...string) {
	t.Helper()
	for _, w := range want {
		if !strings.Contains(out, w) {
			t.Errorf("output does not contain %s:\n%s", w, out)
		}
	}
}

func write(t *testing.T, client *vault.Client, path string, data map[string]interface{}) *vault.Secret {
	t.Helper()
	secret, err := client.Logical().Write(path, data)
	must(t, err)
	return secret
}

func read(t *testing.T, client *vault.Client, path string) *vault.Secret {
	t.Helper()
	secret, err := client.Logical().Read(path)
	must(t, err)
	if secret == nil {
		t.Fatalf("%s: not found", path)
	}
	return secret
}

func toJSON(t *testing.T, v interface{}) string {
	t.Helper()
	b, err := json.Marshal(v)
	must(t, err)
	return string(b)
}

func assertJSON(t *testing.T, what string, got interface{}, want string) {
	t.Helper()
	if g := toJSON(t, got); g != want {
		t.Errorf("%s\n got: %s\nwant: %s", what, g, want)
	}
}

func retry(t *testing.T, f func() error) {
	t.Helper()
	var err error
	for i := 0; i < 20; i++ {
		if err = f(); err == nil {
			return
		}
		time.Sleep(250 * time.Millisecond)
	}
	t.Fatal(err)
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}
