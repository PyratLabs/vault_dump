package auth

import (
	"regexp"
	"slices"
	"strings"

	"github.com/PyratLabs/vault_dump/core"

	vault "github.com/hashicorp/vault/api"
)

// a policy that uses the name or metadata an app has in a login method
var aliasAccessor = regexp.MustCompile(`identity\.entity\.aliases\.([^.}\s]+)`)

// UpdatePolicies replaces the accessors of login methods in policies with those
// that the methods at the same paths have on this server. Every server makes its
// own, and with a wrong one a policy denies access without saying why.
// planned are the login methods that a dry run would create.
func UpdatePolicies(client *vault.Client, policies []core.Policy, accessors map[string]string, planned []core.MountDump) []core.Policy {
	if !slices.ContainsFunc(policies, func(p core.Policy) bool { return aliasAccessor.MatchString(p.Policy) }) {
		return policies
	}
	methods, err := client.Sys().ListAuth()
	if err != nil {
		core.Logger.Warn("cannot list login methods, restoring policies that contain the ID of one as they are", "err", err)
		return policies
	}

	var replace []string
	here := map[string]bool{}
	for old, mount := range accessors {
		if m := methods[strings.TrimPrefix(mount, core.AuthPath)]; m != nil && old != "" {
			replace = append(replace, old, m.Accessor)
		}
	}
	for _, m := range methods {
		here[m.Accessor] = true
	}
	replacer := strings.NewReplacer(replace...)

	policies = slices.Clone(policies)
	for i, p := range policies {
		path := core.PolicyPath + p.Name
		if text := replacer.Replace(p.Policy); text != p.Policy {
			core.Logger.Info("policy gets the login method's ID on this server", "path", path)
			policies[i].Policy = text
		}
		for _, match := range aliasAccessor.FindAllStringSubmatch(policies[i].Policy, -1) {
			id := match[1]
			if here[id] {
				continue
			}
			if slices.ContainsFunc(planned, func(m core.MountDump) bool { return m.Mount == accessors[id] }) {
				core.Logger.Info("policy would get the ID of a login method that this restore creates", "path", path)
			} else {
				core.Logger.Warn("policy has the ID of a login method that is not on this server, it will deny access",
					"path", path, "id", id, "method", accessors[id])
			}
		}
	}
	return policies
}
