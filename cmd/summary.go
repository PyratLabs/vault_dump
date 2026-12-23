package cmd

import (
	core "github.com/PyratLabs/vault_dump/core"
	hclog "github.com/hashicorp/go-hclog"
)

// summary is what a dump or restore did, logged at its end.
type summary struct {
	mounts, secrets, transitKeys, policies, logins int

	skipped, failed []string   // paths of mounts, secrets, transit keys, policies and logins
	plan            *core.Plan // only for a dry run
	todo            []string   // what a restored login still needs, which Vault does not give out
}

func (s summary) log(msg string) {
	level := hclog.Info
	args := []interface{}{"mounts", s.mounts, "secrets", s.secrets, "transit_keys", s.transitKeys, "policies", s.policies, "logins", s.logins}
	if s.plan != nil {
		args = []interface{}{"mounts", s.mounts, "create", s.plan.Create,
			"overwrite", s.plan.Overwrite, "unchanged", s.plan.Unchanged}
		if s.plan.Overwrite > 0 {
			level = hclog.Warn
		}
	}
	if len(s.skipped) > 0 {
		level = hclog.Warn
		args = append(args, "skipped", s.skipped)
	}
	if len(s.failed) > 0 {
		level = hclog.Error
		args = append(args, "failed", s.failed)
	}
	core.Logger.Log(level, msg, args...)
	for _, t := range s.todo {
		core.Logger.Warn("still to do by hand: " + t)
	}
}
