// Package auth dumps and restores login methods with their settings and roles.
package auth

import (
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/PyratLabs/vault_dump/core"

	vault "github.com/hashicorp/vault/api"
)

const (
	approle    = "approle"
	kubernetes = "kubernetes"

	// Vault reports that there is a reviewer token, but not the token
	reviewerSet = "token_reviewer_jwt_set"
)

func supported(methodType string) bool {
	return methodType == approle || methodType == kubernetes
}

func isRole(path string) bool { return strings.Contains(path, "/role/") }

// CountRoles counts the roles of login methods in a dump.
func CountRoles(methods []core.MountDump) (n int) {
	for _, m := range methods {
		for _, p := range m.Paths {
			if isRole(p.Path) {
				n++
			}
		}
	}
	return n
}

// read returns what Vault has at a path, nil if there is nothing. An AppRole
// role gets its role_id, which has a path of its own but can be written with it.
func read(client *vault.Client, methodType string, path string) (map[string]interface{}, error) {
	sec, err := client.Logical().Read(path)
	if err != nil || sec == nil {
		return nil, err
	}
	if methodType == approle {
		id, err := client.Logical().Read(path + "/role-id")
		if err != nil {
			return nil, err
		}
		if id != nil {
			sec.Data["role_id"] = id.Data["role_id"]
		}
	}
	return sec.Data, nil
}

// Dump returns the login methods that --path selects, the path of every login
// method by its accessor, and the paths it could not read.
func Dump(client *vault.Client) (methods []core.MountDump, accessors map[string]string, skipped []string) {
	selects := func(path string) bool {
		whole, selected := core.Select(path)
		return whole || len(selected) > 0
	}
	if !selects(core.AuthPath) && !selects(core.PolicyPath) {
		return nil, nil, nil
	}

	all, err := client.Sys().ListAuth()
	if err != nil {
		core.Logger.Warn("cannot list login methods, dumping without them", "err", err)
		if selects(core.AuthPath) {
			skipped = []string{core.AuthPath}
		}
		return nil, nil, skipped
	}

	methods = []core.MountDump{} // not nil: it is recorded
	accessors = map[string]string{}
	for _, name := range slices.Sorted(maps.Keys(all)) {
		method, mount := all[name], core.AuthPath+name
		accessors[method.Accessor] = mount
		if !selects(mount) {
			continue
		}
		if !supported(method.Type) {
			// every Vault has the token method: as skipped it would hide the real ones
			if method.Type != "token" && method.Type != "ns_token" {
				core.Logger.Warn("login method type not supported", "path", mount, "type", method.Type)
				skipped = append(skipped, mount)
			}
			continue
		}

		core.Logger.Info("backing up login method", "path", mount, "type", method.Type)
		m := core.NewMountDump(mount, method)
		paths, noList := list(client, mount, method.Type)
		skipped = append(skipped, noList...)
		for _, path := range paths {
			data, err := read(client, method.Type, path)
			if err != nil {
				core.Logger.Warn("cannot read login method, skipping", "path", path, "err", err)
				skipped = append(skipped, path)
			} else if data != nil {
				m.Paths = append(m.Paths, core.PathDump{Path: path, Secrets: []interface{}{data}})
			}
		}
		methods = append(methods, m)
	}
	return methods, accessors, skipped
}

// list returns the selected paths of a login method that can have something, and
// the folder it could not list.
func list(client *vault.Client, mount string, methodType string) (paths []string, skipped []string) {
	if config := mount + "config"; methodType == kubernetes && core.IsSelected(config) {
		paths = append(paths, config)
	}

	roles := mount + "role/"
	whole, selected := core.Select(roles)
	isFolder := func(p string) bool { return strings.HasSuffix(p, "/") }
	if !whole && !slices.ContainsFunc(selected, isFolder) { // no need to list: a token may not be allowed to
		return append(paths, selected...), nil
	}

	var names struct {
		Keys []string `json:"keys"`
	}
	sec, err := client.Logical().List(roles)
	if err == nil && sec != nil {
		err = core.MarshalUnmarshal(sec.Data, &names)
	}
	if err != nil {
		core.Logger.Warn("cannot list roles, skipping them", "path", roles, "err", err)
		return paths, []string{roles}
	}
	for _, name := range names.Keys {
		if core.IsSelected(roles + name) {
			paths = append(paths, roles+name)
		}
	}
	return paths, nil
}

// Restore creates the login methods, settings and roles that do not exist, and
// keeps those that do. It returns how many roles it wrote, every path that
// failed, and what has to be set by hand because Vault does not give it out.
// With a plan it only compares them.
func Restore(client *vault.Client, methods []core.MountDump, plan *core.Plan) (roles int, failed, todo []string) {
	existing, err := client.Sys().ListAuth()
	if err != nil {
		core.Logger.Error("cannot list login methods", "err", err)
		return 0, []string{core.AuthPath}, nil
	}

	for _, m := range methods {
		name := strings.TrimPrefix(m.Mount, core.AuthPath)
		target, exists := existing[name]
		switch {
		case !supported(m.Type):
			core.Logger.Error("cannot restore this type of login method", "path", m.Mount, "type", m.Type)
			failed = append(failed, m.Mount)
			continue
		case exists && target.Type != m.Type:
			core.Logger.Error("login method has another type than in the dump, not restoring into it",
				"path", m.Mount, "type", target.Type, "dump type", m.Type)
			failed = append(failed, m.Mount)
			continue
		case !exists && plan != nil:
			core.Logger.Info("would create login method", "path", m.Mount, "type", m.Type)
		case !exists:
			if err := client.Sys().EnableAuthWithOptions(name, core.MountInput(m)); err != nil {
				core.Logger.Error("could not create login method, skipping it", "path", m.Mount, "err", err)
				failed = append(failed, m.Mount)
				continue
			}
			core.Logger.Info("created login method", "path", m.Mount, "type", m.Type)
		}

		for _, p := range m.Paths {
			var dumped map[string]interface{}
			if len(p.Secrets) == 1 {
				dumped, _ = p.Secrets[0].(map[string]interface{})
			}
			created, err := restorePath(client, m.Type, p.Path, settings(dumped), exists, plan)
			if err != nil {
				core.Logger.Error("failed to restore login method", "path", p.Path, "err", err)
				failed = append(failed, p.Path)
			} else if created && plan == nil && isRole(p.Path) {
				roles++
			}
			if created && dumped["bind_secret_id"] == true {
				todo = append(todo, "secret_id for "+p.Path)
			}
			if created && dumped[reviewerSet] == true {
				todo = append(todo, "token_reviewer_jwt in "+p.Path)
			}
		}
	}
	return roles, failed, todo
}

// restorePath writes a role or settings, unless there is something already. An
// error together with created means that it is there, but not as in the dump.
func restorePath(client *vault.Client, methodType, path string, want map[string]interface{}, methodExists bool, plan *core.Plan) (created bool, err error) {
	if methodExists {
		current, err := read(client, methodType, path)
		if err != nil {
			return false, err
		}
		if current != nil {
			if diff := differing(want, current); len(diff) > 0 {
				core.Logger.Warn("login method differs from the dump, keeping it", "path", path, "settings", diff)
				return false, nil
			}
			core.Logger.Debug("login method is unchanged", "path", path)
			if plan != nil {
				plan.Unchanged++
			}
			return false, nil
		}
	}

	if plan != nil {
		core.Logger.Info("would restore login method", "path", path)
		plan.Create++
		return true, nil
	}
	if _, err := client.Logical().Write(path, want); err != nil {
		return false, err
	}

	// Vault accepts a setting it does not know without a warning, and that can be
	// a restriction on who may log in
	got, err := read(client, methodType, path)
	if err != nil {
		return true, err
	}
	if lost := differing(want, got); len(lost) > 0 {
		return true, fmt.Errorf("it was written, but this server did not take over these settings, check who can log in: %s", strings.Join(lost, ", "))
	}
	core.Logger.Info("restored login method", "path", path)
	return true, nil
}

// differing returns the settings in want that have another value in got. Vault
// and OpenBao write "not set" in different ways: null, "", 0, false, [] and {}.
func differing(want, got map[string]interface{}) (names []string) {
	for _, k := range slices.Sorted(maps.Keys(want)) {
		if normal(want[k]) != normal(got[k]) {
			names = append(names, k)
		}
	}
	return names
}

func normal(v interface{}) string {
	out, _ := json.Marshal(v) // it came from JSON
	switch s := string(out); s {
	case `null`, `""`, `0`, `false`, `[]`, `{}`:
		return ""
	default:
		return s
	}
}

// settings returns the data of a dump that can be written.
func settings(dumped map[string]interface{}) map[string]interface{} {
	out := maps.Clone(dumped)
	delete(out, reviewerSet)
	for k := range dumped {
		// a role made with the old name of a setting has both, and Vault drops the
		// old one when it gets both
		if _, ok := dumped["token_"+k]; ok {
			delete(out, k)
		}
	}
	return out
}
