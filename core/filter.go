package core

import (
	"fmt"
	"slices"
	"strings"
)

// PathUsage is the help text of --path, which every command has.
const PathUsage = "only this secret, transit key, policy or login role, e.g. apps/db, or with a / at the\n" +
	"end everything in this folder or mount, e.g. apps/ (can be repeated)"

// covers reports whether a filter selects path. A filter ending in / selects
// everything below it: apps/db and apps/db/ can both exist and are different.
func covers(filter []string, path string) bool {
	return slices.ContainsFunc(filter, func(f string) bool {
		return f == path || strings.HasSuffix(f, "/") && strings.HasPrefix(path, f)
	})
}

// IsSelected reports whether --path selects path; without --path everything is.
func IsSelected(path string) bool {
	return len(Paths) == 0 || covers(Paths, path)
}

// Select returns what --path selects in a mount: all of it, or some paths, which
// are folders when they end in /. Neither means nothing.
func Select(mount string) (whole bool, paths []string) {
	if IsSelected(mount) {
		return true, nil
	}
	for _, f := range Paths {
		if strings.HasPrefix(f, mount) {
			paths = append(paths, f)
		}
	}
	slices.Sort(paths)
	return false, slices.Compact(paths)
}

// fullPath is the path of a secret or transit key with its mount, as in --path.
func fullPath(m MountDump, p PathDump) string {
	if m.Type == "transit" {
		return m.Mount + p.Path
	}
	return p.Path
}

// CheckPaths returns an error if a --path selects nothing in the dump.
func CheckPaths(d VaultDump) error {
	for _, f := range Paths {
		filter := []string{f}
		if !slices.ContainsFunc(slices.Concat(d.Mounts, d.Auth), func(m MountDump) bool {
			return covers(filter, m.Mount) || slices.ContainsFunc(m.Paths, func(p PathDump) bool {
				return covers(filter, fullPath(m, p))
			})
		}) && !slices.ContainsFunc(d.Policies, func(p Policy) bool { return covers(filter, PolicyPath+p.Name) }) {
			hint := ""
			if !strings.HasSuffix(f, "/") {
				hint = ", to select a folder or mount end it with a /"
			}
			return fmt.Errorf("--path %q matches nothing in the dump%s", f, hint)
		}
	}
	return nil
}

// FilterDump removes what --path does not select from a dump that was read, and
// marks mounts that are not complete.
func FilterDump(d *VaultDump) error {
	if err := CheckPaths(*d); err != nil {
		return err
	}

	d.Mounts = filterMounts(d.Mounts, d.Only)
	d.Auth = filterMounts(d.Auth, d.Only)
	d.Policies = slices.DeleteFunc(d.Policies, func(p Policy) bool { return !IsSelected(PolicyPath + p.Name) })

	if len(Paths) > 0 {
		d.Skipped = slices.DeleteFunc(d.Skipped, func(s string) bool {
			return !covers(Paths, strings.TrimSuffix(s, " (settings)"))
		})
	}
	return nil
}

func filterMounts(all []MountDump, only []string) []MountDump {
	mounts := all[:0:0] // stays nil if it was: not recorded
	for _, m := range all {
		whole, _ := Select(m.Mount)
		if !whole {
			m.Paths = slices.DeleteFunc(m.Paths, func(p PathDump) bool { return !covers(Paths, fullPath(m, p)) })
			if len(m.Paths) == 0 {
				continue
			}
		}
		m.Partial = !whole || len(only) > 0 && !covers(only, m.Mount)
		mounts = append(mounts, m)
	}
	return mounts
}
