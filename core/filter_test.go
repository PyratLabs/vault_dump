package core

import (
	"reflect"
	"strings"
	"testing"
)

func setPaths(t *testing.T, paths ...string) {
	Paths = paths
	t.Cleanup(func() { Paths = nil })
}

func TestSelect(t *testing.T) {
	tests := []struct {
		filter []string
		whole  bool
		paths  []string
	}{
		{nil, true, nil},
		{[]string{"apps/prod/"}, true, nil},
		{[]string{"apps/"}, true, nil},
		{[]string{"apps/prod/db", "other/x", "apps/prod/a/", "apps/prod/db"}, false, []string{"apps/prod/a/", "apps/prod/db"}},
		{[]string{"apps/prod/db", "apps/prod/"}, true, nil},
		{[]string{"other/"}, false, nil},
		{[]string{"apps/prod"}, false, nil}, // a secret or key of that name, not the mount
		{[]string{""}, false, nil},          // e.g. an unset variable: not everything
		{[]string{"/"}, false, nil},
	}
	for _, tt := range tests {
		setPaths(t, tt.filter...)
		whole, paths := Select("apps/prod/")
		if whole != tt.whole || (!whole && !reflect.DeepEqual(paths, tt.paths)) {
			t.Errorf("%q: got %v %v, want %v %v", tt.filter, whole, paths, tt.whole, tt.paths)
		}
	}
}

func TestFilterDump(t *testing.T) {
	tests := []struct {
		name    string
		filter  []string
		only    []string // filter the dump was made with
		want    string   // mounts, ~ when partial, with their paths
		skipped string
		err     string
	}{
		{name: "no filter", want: "apps/[apps/db apps/db/x apps/dbx] empty/[] transit/[k1 k2]", skipped: "apps/ (settings) apps/db/y transit/no"},
		{name: "one secret, not the folder of that name", filter: []string{"apps/db"}, want: "~apps/[apps/db]"},
		{name: "a folder, not the secret of that name", filter: []string{"apps/db/"}, want: "~apps/[apps/db/x]", skipped: "apps/db/y"},
		{name: "a mount", filter: []string{"apps/"}, want: "apps/[apps/db apps/db/x apps/dbx]", skipped: "apps/ (settings) apps/db/y"},
		{name: "an empty mount", filter: []string{"empty/"}, want: "empty/[]"},
		{name: "a transit key and a secret", filter: []string{"transit/k1", "apps/dbx"}, want: "~apps/[apps/dbx] ~transit/[k1]"},
		{name: "one of two matches nothing", filter: []string{"apps/db", "apps/nope/"}, err: `"apps/nope/"`},
		{name: "forgotten slash", filter: []string{"transit"}, err: "end it with a /"},
		{name: "empty path", filter: []string{""}, err: `""`},
		{name: "partial dump, no filter", only: []string{"apps/db"}, want: "~apps/[apps/db apps/db/x apps/dbx] ~empty/[] ~transit/[k1 k2]", skipped: "apps/ (settings) apps/db/y transit/no"},
		{name: "partial dump, whole mount selected", only: []string{"apps/db"}, filter: []string{"empty/"}, want: "~empty/[]"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			setPaths(t, tt.filter...)
			d := VaultDump{Only: tt.only, Skipped: []string{"apps/ (settings)", "apps/db/y", "transit/no"}, Mounts: []MountDump{
				{Mount: "apps/", Type: "kv", Paths: []PathDump{{Path: "apps/db"}, {Path: "apps/db/x"}, {Path: "apps/dbx"}}},
				{Mount: "empty/", Type: "kv"},
				{Mount: "transit/", Type: "transit", Paths: []PathDump{{Path: "k1"}, {Path: "k2"}}},
			}}
			err := FilterDump(&d)
			if tt.err != "" {
				if err == nil || !strings.Contains(err.Error(), tt.err) {
					t.Fatalf("want an error with %s, got %v", tt.err, err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			var got []string
			for _, m := range d.Mounts {
				var paths []string
				for _, p := range m.Paths {
					paths = append(paths, p.Path)
				}
				s := m.Mount + "[" + strings.Join(paths, " ") + "]"
				if m.Partial {
					s = "~" + s
				}
				got = append(got, s)
			}
			if g := strings.Join(got, " "); g != tt.want {
				t.Errorf("mounts\n got: %s\nwant: %s", g, tt.want)
			}
			if g := strings.Join(d.Skipped, " "); g != tt.skipped || d.Skipped == nil {
				t.Errorf("skipped: got %q, want %q", d.Skipped, tt.skipped)
			}
		})
	}
}

func TestFilterDumpPolicies(t *testing.T) {
	for filter, want := range map[string]string{"": "a team/b", "sys/policies/acl/a": "a", "sys/policies/acl/team/": "team/b", "sys/policies/acl/": "a team/b", "apps/": ""} {
		setPaths(t)
		if filter != "" {
			setPaths(t, filter)
		}
		d := VaultDump{Mounts: []MountDump{{Mount: "apps/", Type: "kv"}}, Policies: []Policy{{Name: "a"}, {Name: "team/b"}}}
		if err := FilterDump(&d); err != nil {
			t.Errorf("%q: %v", filter, err)
		}
		var got []string
		for _, p := range d.Policies {
			got = append(got, p.Name)
		}
		if g := strings.Join(got, " "); g != want {
			t.Errorf("%q: got %q, want %q", filter, g, want)
		}
	}
}

func TestFilterDumpAuth(t *testing.T) {
	for filter, want := range map[string]string{
		"": "auth/approle/role/app auth/approle/role/b auth/k8s/config", "auth/": "auth/approle/role/app auth/approle/role/b auth/k8s/config",
		"auth/k8s/": "auth/k8s/config", "auth/approle/role/app": "auth/approle/role/app", "sys/policies/acl/a": "",
	} {
		setPaths(t)
		if filter != "" {
			setPaths(t, filter)
		}
		d := VaultDump{Policies: []Policy{{Name: "a"}}, Accessors: map[string]string{"auth_approle_1": "auth/approle/"}, Auth: []MountDump{
			{Mount: "auth/approle/", Type: "approle", Paths: []PathDump{{Path: "auth/approle/role/app"}, {Path: "auth/approle/role/b"}}},
			{Mount: "auth/k8s/", Type: "kubernetes", Paths: []PathDump{{Path: "auth/k8s/config"}}}}}
		if err := FilterDump(&d); err != nil {
			t.Errorf("%q: %v", filter, err)
		}
		var got []string
		for _, m := range d.Auth {
			for _, p := range m.Paths {
				got = append(got, p.Path)
			}
		}
		if g := strings.Join(got, " "); g != want {
			t.Errorf("%q: got %q, want %q", filter, g, want)
		}
		if len(d.Accessors) != 1 { // policies need them, also when they are all that is selected
			t.Errorf("%q: the accessors are gone", filter)
		}
	}
}
