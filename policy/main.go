// Package policy dumps and restores ACL policies.
package policy

import (
	"slices"
	"strings"

	"github.com/PyratLabs/vault_dump/core"

	vault "github.com/hashicorp/vault/api"
)

// read returns nil if there is no such policy.
func read(client *vault.Client, name string) (*core.Policy, error) {
	sec, err := client.Logical().Read(core.PolicyPath + name)
	if err != nil || sec == nil {
		return nil, err
	}
	var p core.Policy
	if err := core.MarshalUnmarshal(sec.Data, &p); err != nil {
		return nil, err
	}
	p.Name = name
	return &p, nil
}

// Dump returns the policies that --path selects, and the paths it could not
// read: a token that may only read secrets still makes a dump of them.
func Dump(client *vault.Client) (policies []core.Policy, skipped []string) {
	whole, selected := core.Select(core.PolicyPath)
	if !whole && len(selected) == 0 {
		return nil, nil
	}

	var names []string
	isFolder := func(p string) bool { return strings.HasSuffix(p, "/") }
	if whole || slices.ContainsFunc(selected, isFolder) {
		var list struct {
			Keys []string `json:"keys"`
		}
		sec, err := client.Logical().List(core.PolicyPath)
		if err == nil && sec != nil {
			err = core.MarshalUnmarshal(sec.Data, &list)
		}
		if err != nil {
			core.Logger.Warn("cannot list policies, dumping without them", "err", err)
			return nil, []string{core.PolicyPath}
		}
		names = slices.DeleteFunc(list.Keys, func(name string) bool { return !core.IsSelected(core.PolicyPath + name) })
	} else { // no need to list: a token may not be allowed to
		for _, p := range selected {
			names = append(names, strings.TrimPrefix(p, core.PolicyPath))
		}
	}

	for _, name := range names {
		if name == "root" { // Vault does not allow changing it
			continue
		}
		core.Logger.Info("backing up policy", "path", core.PolicyPath+name)
		p, err := read(client, name)
		if err != nil || p == nil {
			core.Logger.Warn("cannot read policy, skipping", "path", core.PolicyPath+name, "err", err)
			skipped = append(skipped, core.PolicyPath+name)
			continue
		}
		policies = append(policies, *p)
	}
	return policies, skipped
}

// Restore creates the policies that do not exist. Those that differ are kept,
// or replaced with overwrite. It returns how many it wrote and every path that
// failed. With a plan it only compares them.
func Restore(client *vault.Client, policies []core.Policy, overwrite bool, plan *core.Plan) (written int, failed []string) {
	for _, p := range policies {
		path := core.PolicyPath + p.Name
		current, err := read(client, p.Name)
		if err != nil {
			core.Logger.Error("cannot read policy to compare it", "path", path, "err", err)
			failed = append(failed, path)
			continue
		}

		switch {
		case current != nil && current.Policy == p.Policy:
			core.Logger.Debug("policy is unchanged", "path", path)
			if plan != nil {
				plan.Unchanged++
			}
			continue
		case current != nil && !overwrite:
			core.Logger.Warn("policy differs from the dump, keeping it (--overwrite-policies replaces it)", "path", path)
			continue
		case plan != nil && current == nil:
			core.Logger.Info("would create policy", "path", path)
			plan.Create++
			continue
		case plan != nil:
			core.Logger.Warn("would replace policy", "path", path)
			plan.Overwrite++
			continue
		}

		if _, err := client.Logical().Write(path, map[string]interface{}{"policy": p.Policy}); err != nil {
			core.Logger.Error("failed to restore policy", "path", path, "err", err)
			failed = append(failed, path)
			continue
		}
		core.Logger.Info("restored policy", "path", path)
		written++
	}
	return written, failed
}
