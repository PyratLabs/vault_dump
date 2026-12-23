package cmd

import (
	"strings"
	"testing"
)

func TestReport(t *testing.T) {
	const head = `{"timestamp":1798042146,"address":"https://vault:8200","mounts":[
		{"mount":"transit/","type":"transit","version":1,"paths":[
			{"path":"k1","secrets":[{"backup":"s3cret-backup"}]},{"path":"old","secrets":null}]},
		{"mount":"empty/","type":"kv","version":1,"paths":null},
		{"mount":"apps/","type":"kv","version":2,"paths":[
			{"path":"apps/db","secrets":[{"key":"s3cret-field","value":"s3cret-value"}]},
			{"path":"apps/\u001b[2Jevil","secrets":[]}]}]`
	const body = `Created:    2026-12-23 16:09:06 UTC
Vault:      https://vault:8200
Signature:  valid
Contents:   3 mounts, 2 secrets, 1 transit key

apps/ (kv v2, 2 secrets)
  "apps/\x1b[2Jevil"
  apps/db
empty/ (kv v1, 0 secrets)
transit/ (transit, 1 transit key)
  transit/k1
  transit/old (no backup in this dump)

`
	for name, tt := range map[string]struct{ json, want string }{
		"partial dump":      {head + `,"skipped":[],"only":["apps/","transit/k1"]}`, strings.Replace(body, "Contents:", "Only:       apps/, transit/k1\nContents:", 1) + "Not in this dump: nothing was skipped\n"},
		"something skipped": {head + `,"auth":[],"skipped":["transit/nobackup","sys/policies/acl/"]}`, body + "Not in this dump:\n  sys/policies/acl/\n  transit/nobackup\n"},
		"nothing skipped": {head + `,"skipped":[],"auth":[{"mount":"auth/approle/","type":"approle","paths":[{"path":"auth/approle/role/app","secrets":[{"role_id":"s3cret-id"}]}]}],"policies":[{"name":"team/app","policy":"s3cret-policy"},{"name":"default","policy":""}]}`,
			strings.Replace(strings.TrimSuffix(body, "\n"), "1 transit key\n\n", "1 transit key, 1 login method, 2 policies\n\n", 1) +
				"auth/approle/ (approle, 1 role)\n  auth/approle/role/app\npolicies (2)\n  sys/policies/acl/default\n  sys/policies/acl/team/app\n\nNot in this dump: nothing was skipped\n"},
		"dump without policies": {head + `,"auth":[],"skipped":[]}`, body + "Not in this dump:\n  sys/policies/acl/ (the dump was made with v0.8.0 or older)\n"},
		"dump without logins": {head + `,"skipped":[],"policies":[{"name":"default"}]}`, strings.Replace(strings.TrimSuffix(body, "\n"), "1 transit key\n\n", "1 transit key, 1 policy\n\n", 1) +
			"policies (1)\n  sys/policies/acl/default\n\nNot in this dump:\n  auth/ (the dump was made with v0.11.1 or older)\n"},
		"older dump": {head + `}`, body + "Not in this dump: not recorded, the dump was made with v0.6.0 or older\n"},
	} {
		t.Run(name, func(t *testing.T) {
			d, err := parseDump([]byte(tt.json))
			if err != nil {
				t.Fatal(err)
			}
			var out strings.Builder
			writeReport(&out, d, "valid")
			if out.String() != tt.want {
				t.Errorf("got:\n%s\nwant:\n%s", out.String(), tt.want)
			}
		})
	}
}

func TestParseDumpRejectsOtherFiles(t *testing.T) {
	for _, content := range []string{``, `[1]`, `{"timestamp":1`} {
		if _, err := parseDump([]byte(content)); err == nil {
			t.Errorf("%q is not a dump, want an error", content)
		}
	}
}
