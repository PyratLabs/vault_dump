package kv

import (
	"encoding/json"
	"reflect"
	"testing"

	"github.com/PyratLabs/vault_dump/core"
	vault "github.com/hashicorp/vault/api"
)

func TestDumpKvMountSettings(t *testing.T) {
	denied := reply{403, `{"errors":["permission denied"]}`}
	client, _ := fakeVault(t, map[string]reply{
		"GET /v1/apps/config":            {200, `{"data":{"cas_required":true,"delete_version_after":"768h0m0s","max_versions":7}}`},
		"LIST /v1/apps/metadata":         {200, `{"data":{"keys":["custom","default","denied"]}}`},
		"GET /v1/apps/data/custom":       {200, `{"data":{"data":{},"metadata":{"version":1}}}`},
		"GET /v1/apps/data/default":      {200, `{"data":{"data":{},"metadata":{"version":1}}}`},
		"GET /v1/apps/data/denied":       {200, `{"data":{"data":{},"metadata":{"version":1}}}`},
		"GET /v1/apps/metadata/custom":   {200, `{"data":{"cas_required":false,"custom_metadata":{"owner":"me"},"delete_version_after":"0s","max_versions":3,"current_version":1}}`},
		"GET /v1/apps/metadata/default":  {200, `{"data":{"cas_required":false,"custom_metadata":null,"delete_version_after":"0s","max_versions":0}}`},
		"GET /v1/apps/metadata/denied":   denied,
		"GET /v1/locked/config":          denied,
		"GET /v1/locked/metadata/unused": denied,
	})
	v2 := &vault.MountOutput{Type: "kv", Options: map[string]string{"version": "2"}}

	out := DumpKvMount(client, "apps/", v2)
	if got := toJSON(t, out.KvConfig); got != `{"max_versions":7,"cas_required":true,"delete_version_after":"768h0m0s"}` {
		t.Errorf("mount settings: got %s", got)
	}
	got := map[string]string{}
	for _, p := range out.Paths {
		got[p.Path] = toJSON(t, p.Settings)
	}
	// {} is known to be the default, null is not known
	want := map[string]string{"apps/custom": `{"max_versions":3,"custom_metadata":{"owner":"me"}}`, "apps/default": `{}`, "apps/denied": `null`}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("secret settings\n got: %v\nwant: %v", got, want)
	}
	if want := []string{"apps/denied (settings)"}; !reflect.DeepEqual(out.Skipped, want) {
		t.Errorf("skipped: got %v, want %v", out.Skipped, want)
	}

	if out := DumpKvMount(client, "locked/", v2); !reflect.DeepEqual(out.Skipped, []string{"locked/ (settings)"}) {
		t.Errorf("skipped: got %v", out.Skipped)
	}
}

func toJSON(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestRestoreKvMountSettings(t *testing.T) {
	const (
		current = `{"data":{"cas_required":false,"custom_metadata":null,"delete_version_after":"0s","max_versions":9}}`
		dumped  = `{"cas_required":false,"custom_metadata":{"owner":"me"},"delete_version_after":"0s","max_versions":3}`
		reset   = `{"cas_required":false,"custom_metadata":null,"delete_version_after":"0s","max_versions":0}`
	)
	custom := &core.KvSettings{MaxVersions: 3, CustomMetadata: map[string]string{"owner": "me"}}
	tests := []struct {
		name      string
		settings  *core.KvSettings
		current   *reply // to reading the metadata, nil: no such secret
		overwrite bool
		dryRun    bool
		want      any // body of the settings write, nil: none
		failed    bool
	}{
		{name: "new secret", settings: custom, want: dumped},
		{name: "new secret with defaults", settings: &core.KvSettings{}},
		{name: "existing secret keeps its settings", settings: custom, current: &reply{200, current}},
		{name: "existing secret, overwrite", settings: custom, current: &reply{200, current}, overwrite: true, want: dumped},
		{name: "existing secret, overwrite with defaults", settings: &core.KvSettings{}, current: &reply{200, current}, overwrite: true, want: reset},
		{name: "same settings, overwrite", settings: &core.KvSettings{MaxVersions: 9}, current: &reply{200, current}, overwrite: true},
		{name: "older dump, overwrite", current: &reply{200, current}, overwrite: true},
		{name: "defaults need no access to the metadata", settings: &core.KvSettings{}, current: &reply{403, `{"errors":["permission denied"]}`}},
		{name: "not readable", settings: custom, current: &reply{403, `{"errors":["permission denied"]}`}, failed: true},
		{name: "dry run", settings: custom, current: &reply{200, current}, overwrite: true, dryRun: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			core.OverwriteSettings = tt.overwrite
			t.Cleanup(func() { core.OverwriteSettings = false })
			routes := map[string]reply{"PUT /v1/kv/data/app": {200, `{"data":{"version":1}}`}, "PUT /v1/kv/metadata/app": {204, ``}}
			if tt.current != nil {
				routes["GET /v1/kv/metadata/app"] = *tt.current
			}
			client, writes := fakeVault(t, routes)
			var plan *core.Plan
			if tt.dryRun {
				plan = &core.Plan{}
			}

			failed := RestoreKvMount(client, "kv/", map[string]string{"version": "2"}, []core.PathDump{{Path: "kv/app", Settings: tt.settings}}, plan)

			if (len(failed) == 1) != tt.failed {
				t.Errorf("failed: got %v", failed)
			}
			if got, _ := writes.Load("/v1/kv/metadata/app"); got != tt.want {
				t.Errorf("settings written\n got: %v\nwant: %v", got, tt.want)
			}
			// the value is restored even when the settings cannot be
			if _, ok := writes.Load("/v1/kv/data/app"); ok == tt.dryRun {
				t.Errorf("value written: %v, dry run: %v", ok, tt.dryRun)
			}
		})
	}
}

func TestRestoreKvConfig(t *testing.T) {
	const written = `{"cas_required":true,"delete_version_after":"0s","max_versions":7}`
	v1, v2 := map[string]string{"version": "1"}, map[string]string{"version": "2"}
	tests := []struct {
		name      string
		options   map[string]string
		newMount  bool
		overwrite bool
		want      any
	}{
		{name: "new mount", options: v2, newMount: true, want: written},
		{name: "existing mount keeps its settings", options: v2},
		{name: "existing mount, overwrite", options: v2, overwrite: true, want: written},
		{name: "a v1 mount has no settings", options: v1, overwrite: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			core.OverwriteSettings = tt.overwrite
			t.Cleanup(func() { core.OverwriteSettings = false })
			client, writes := fakeVault(t, map[string]reply{
				"GET /v1/kv/config": {200, `{"data":{"cas_required":false,"delete_version_after":"0s","max_versions":0}}`},
				"PUT /v1/kv/config": {204, ``},
			})
			if err := RestoreKvConfig(client, "kv/", tt.options, &core.KvSettings{MaxVersions: 7, CasRequired: true}, tt.newMount, nil); err != nil {
				t.Error(err)
			}
			if got, _ := writes.Load("/v1/kv/config"); got != tt.want {
				t.Errorf("config written\n got: %v\nwant: %v", got, tt.want)
			}
		})
	}
}
