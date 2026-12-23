/*
Copyright © 2021 Xan Manning <xan@manning.io>
All rights reserved.

Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions are met:

 1. Redistributions of source code must retain the above copyright notice,
    this list of conditions and the following disclaimer.

 2. Redistributions in binary form must reproduce the above copyright notice,
    this list of conditions and the following disclaimer in the documentation
    and/or other materials provided with the distribution.

 3. Neither the name of the copyright holder nor the names of its contributors
    may be used to endorse or promote products derived from this software
    without specific prior written permission.

THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS"
AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE
LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR
CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF
SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN
CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE)
ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
POSSIBILITY OF SUCH DAMAGE.
*/
package cmd

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"

	"filippo.io/age"
	"github.com/ProtonMail/gopenpgp/v2/crypto"
	auth "github.com/PyratLabs/vault_dump/auth"
	core "github.com/PyratLabs/vault_dump/core"
	kv "github.com/PyratLabs/vault_dump/kv"
	policy "github.com/PyratLabs/vault_dump/policy"
	transit "github.com/PyratLabs/vault_dump/transit"
	"github.com/spf13/cobra"
)

// restoreCmd represents the restore command
var restoreCmd = &cobra.Command{
	Use:   "restore",
	Short: "Restore an encrypted JSON dump to Vault",
	Run: func(cmd *cobra.Command, args []string) {
		runRestore()
	},
}

func init() {
	rootCmd.AddCommand(restoreCmd)

	restoreCmd.PersistentFlags().StringSliceVarP(&core.KeyFile, "key", "k",
		nil, "gpg or age key file to use (private key required for decryption)")

	restoreCmd.PersistentFlags().StringVarP(&core.InFile, "file", "f",
		"", "input file for restore, - for stdin")

	restoreCmd.PersistentFlags().BoolVarP(&core.IgnoreAddress,
		"ignore-address", "i", false, "ignore mismatched restore address")

	addPassphraseFlags(restoreCmd)

	restoreCmd.PersistentFlags().StringVar(&core.VerifyKey, "verify-key", "",
		"gpg public key the dump must be signed with, also for age (see dump --sign-key)")

	restoreCmd.PersistentFlags().BoolVarP(&core.RecreateMount,
		"recreate-mounts", "r", false,
		"re-create mounts if they are not present")

	restoreCmd.PersistentFlags().StringArrayVar(&core.Paths, "path", nil, core.PathUsage)

	restoreCmd.PersistentFlags().BoolVar(&core.DryRun, "dry-run", false,
		"show what would be created or overwritten, without writing to Vault")

	restoreCmd.PersistentFlags().BoolVar(&core.RestorePolicies, "restore-policies", false,
		"also restore policies that do not exist (needs a verified signature)")

	restoreCmd.PersistentFlags().BoolVar(&core.OverwritePolicies, "overwrite-policies", false,
		"like --restore-policies, and replace policies that differ")

	restoreCmd.PersistentFlags().BoolVar(&core.RestoreAuth, "restore-auth", false,
		"also create AppRole and Kubernetes login methods and roles that do not exist\n"+
			"(needs a verified signature)")

	restoreCmd.PersistentFlags().BoolVar(&core.OverwriteSettings, "overwrite-settings", false,
		"also restore the settings of kv v2 mounts and secrets that already exist\n"+
			"(a lower max_versions deletes old versions)")
}

// parseDump reads the JSON of a decrypted dump.
func parseDump(content []byte) (core.VaultDump, error) {
	var dump core.VaultDump
	dec := json.NewDecoder(bytes.NewReader(content))
	dec.UseNumber() // float64 would round large integer secret values
	err := dec.Decode(&dump)
	return dump, err
}

func restore(dumpIn core.VaultDump) {
	var sum summary
	if core.DryRun {
		sum.plan = &core.Plan{}
	}

	core.Logger.Debug("restore() called")

	client, err := core.Authenticate()
	if err != nil {
		core.Logger.Error("failed to create vault client", "err", err)
		os.Exit(1)
	}

	// compare with the address Authenticate resolved, which is what dump saved
	if (dumpIn.Address != core.VaultAddr) && !core.IgnoreAddress {
		core.Logger.Error("VAULT_ADDR does not match address in dump file",
			"address", dumpIn.Address, "VAULT_ADDR", core.VaultAddr)
		core.Logger.Error("to continue use --ignore-address")
		os.Exit(1)
	}

	mountsList, err := client.Sys().ListMounts()
	if err != nil {
		core.Logger.Error("could not list mounts", "VaultAddr", core.VaultAddr, "err", err)
		os.Exit(1)
	}
	core.Logger.Info("connected to vault", "VaultAddr", core.VaultAddr)

	for _, m := range dumpIn.Mounts {
		target, mountExists := mountsList[m.Mount]
		core.Logger.Debug("searching for mount", "mount", m.Mount,
			"found", mountExists)
		if sum.plan != nil {
			sum.plan.NewMount = !mountExists
		}

		if !mountExists {
			if core.RecreateMount {
				if m.Type != "kv" && m.Type != "transit" {
					core.Logger.Error("cannot recreate mount type",
						"type", m.Type, "version", m.Version)
					os.Exit(1)
				}
				if sum.plan != nil {
					core.Logger.Info("would create mount", "mount", m.Mount, "type", m.Type)
				} else if mErr := core.CreateMount(client, m); mErr != nil {
					core.Logger.Error("could not recreate mount, skipping it",
						"mount", m.Mount, "err", mErr)
					sum.failed = append(sum.failed, m.Mount)
					continue
				} else {
					core.Logger.Info("recreated mount", "mount", m.Mount,
						"type", m.Type, "options", m.Options)
				}
			} else {
				core.Logger.Error("could not find mount point, use --recreate-mounts to create it",
					"mount", m.Mount)
				sum.failed = append(sum.failed, m.Mount)
				continue
			}
		} else if target.Type != m.Type {
			core.Logger.Error("mount has another type than in the dump, not restoring into it",
				"mount", m.Mount, "type", target.Type, "dump type", m.Type)
			sum.failed = append(sum.failed, m.Mount)
			continue
		}

		if sum.plan == nil {
			core.Logger.Info("restoring mount point", "mount", m.Mount)
		}
		var failed, skipped []string
		switch m.Type {
		case "kv":
			core.Logger.Debug("mount is a kv", "mount", m.Mount)
			// write in the KV version of the mount that exists now; a
			// mount recreated above has the dump's options
			options := m.Options
			if mountExists {
				options = target.Options
			}
			if mountExists && m.Partial {
				core.Logger.Debug("only part of the mount is restored, keeping its settings", "mount", m.Mount)
			} else if err := kv.RestoreKvConfig(client, m.Mount, options, m.KvConfig, !mountExists, sum.plan); err != nil {
				sum.failed = append(sum.failed, m.Mount+" (settings)")
			}
			failed = kv.RestoreKvMount(client, m.Mount, options, m.Paths, sum.plan)
			sum.secrets += len(m.Paths) - len(failed)
		case "transit":
			core.Logger.Debug("mount is a transit", "mount", m.Mount)
			failed, skipped = transit.RestoreTransitMount(client, m.Mount, m.Paths, sum.plan)
			sum.transitKeys += len(m.Paths) - len(failed) - len(skipped)
		default:
			core.Logger.Warn("unsupported mount type", "type", m.Type)
			sum.skipped = append(sum.skipped, m.Mount)
			continue
		}
		sum.mounts++
		sum.failed = append(sum.failed, failed...)
		sum.skipped = append(sum.skipped, skipped...)
	}

	if core.RestoreAuth {
		if len(dumpIn.Auth) == 0 {
			core.Logger.Error("the dump has no login methods to restore, or --path does not select them")
			sum.failed = append(sum.failed, core.AuthPath)
		} else {
			roles, failed, todo := auth.Restore(client, dumpIn.Auth, sum.plan)
			sum.logins = roles
			sum.failed = append(sum.failed, failed...)
			sum.todo = todo
		}
		if sum.plan != nil {
			core.Logger.Info("a dry run cannot check if this server takes over all settings of login methods, the restore does")
		}
	}

	// last, because a changed policy can take away what this token may do
	if core.RestorePolicies || core.OverwritePolicies {
		if len(dumpIn.Policies) == 0 {
			core.Logger.Error("the dump has no policies to restore, or --path does not select them")
			sum.failed = append(sum.failed, core.PolicyPath)
		}
		var planned []core.MountDump
		if sum.plan != nil && core.RestoreAuth {
			planned = dumpIn.Auth
		}
		policies := auth.UpdatePolicies(client, dumpIn.Policies, dumpIn.Accessors, planned)
		written, failed := policy.Restore(client, policies, core.OverwritePolicies, sum.plan)
		sum.policies = written
		sum.failed = append(sum.failed, failed...)
	}

	if sum.plan != nil {
		sum.log("dry run summary, nothing was written")
		if len(sum.failed) > 0 {
			os.Exit(1)
		}
		return
	}
	sum.log("restore summary")
	if len(sum.failed) > 0 {
		core.Logger.Error("restore incomplete: something failed, see the errors above")
		os.Exit(1)
	}
}

// decryptGPG returns the content together with a SignatureVerificationError
// when only the signature check failed.
func decryptGPG(encDump []byte, verifier *crypto.KeyRing) ([]byte, error) {
	if core.IsAgeFile(encDump) {
		return nil, errors.New("the dump is encrypted with age but --key is a GPG key")
	}
	encMessage, err := crypto.NewPGPMessageFromArmored(string(encDump))
	if err != nil {
		return nil, err
	}
	if verifier == nil { // check against our own key only to warn when unsigned
		verifier = &core.KeyRing
	}
	content, err := core.KeyRing.Decrypt(encMessage, verifier, crypto.GetUnixTime())
	if content == nil {
		return nil, err
	}
	return []byte(content.GetString()), err
}

// openDump decrypts --file with --key and checks its signature; it exits if that
// fails. Without --verify-key a signature that could not be verified is returned
// as the second value, nil means verified.
func openDump() (core.VaultDump, *crypto.SignatureVerificationError) {
	if core.KeyFile == nil {
		core.Logger.Debug("empty key file path string",
			"KeyFile", core.KeyFile)
		core.Logger.Error("--key needs an argument")
		os.Exit(1)
	}

	if len(core.KeyFile) > 1 {
		core.Logger.Debug("too many keys have been specified",
			"KeyFile", core.KeyFile)
		core.Logger.Error("--key can only be specified once to open a dump")
		os.Exit(1)
	}

	if core.InFile == "" {
		core.Logger.Error("input file path required (--file|-f)")
		os.Exit(1)
	}

	core.IsRestore = true
	useAge, err := core.UsesAgeKeys()
	if err != nil {
		core.Logger.Error("unable to use key", "err", err)
		os.Exit(1)
	}
	var identities []age.Identity
	if useAge {
		identities, err = core.LoadAgeIdentities()
		if err != nil {
			core.Logger.Error("unable to load age key", "err", err)
			os.Exit(1)
		}
	} else {
		core.KeyRing = core.LoadKey()
	}

	var encDump []byte
	if core.InFile == core.Stdio {
		encDump, err = io.ReadAll(os.Stdin)
	} else {
		encDump, err = os.ReadFile(core.InFile)
	}
	if err == nil && len(encDump) == 0 { // e.g. the command before it in a pipe failed
		err = errors.New("the dump is empty")
	}
	if err != nil {
		core.Logger.Error("cannot read input file", "file",
			core.InFile, "err", err)
		os.Exit(1)
	} else {
		core.Logger.Info("encrypted input file read", "file", core.InFile)
	}

	var verifier *crypto.KeyRing
	if core.VerifyKey != "" {
		verifier = core.LoadVerifyKey()
	}
	var dumpContent []byte
	if useAge {
		dumpContent, err = core.DecryptAge(encDump, identities, verifier)
	} else {
		dumpContent, err = decryptGPG(encDump, verifier)
	}
	var unverified *crypto.SignatureVerificationError
	var sigErr crypto.SignatureVerificationError
	if errors.As(err, &sigErr) {
		if core.VerifyKey != "" {
			core.Logger.Error("dump signature check failed",
				"file", core.InFile, "verify-key", core.VerifyKey, "err", sigErr.Message)
			os.Exit(1)
		}
		unverified, err = &sigErr, nil
	}
	if err != nil {
		core.Logger.Error("failed decrypting input dump file",
			"file", core.InFile, "err", err)
		os.Exit(1)
	} else {
		core.Logger.Info("decrypted input dump file", "file", core.InFile)
	}

	dump, err := parseDump(dumpContent)
	if err != nil {
		core.Logger.Error("failed to unmarshal dump", "err", err)
		os.Exit(1)
	}
	if err := core.FilterDump(&dump); err != nil {
		core.Logger.Error("cannot select from the dump", "file", core.InFile, "err", err)
		os.Exit(1)
	}
	return dump, unverified
}

func runRestore() {
	core.Logger = core.CreateLogger("vault_dump", core.Debug, core.LogFmt)

	core.Logger.Debug("core.Logger created")
	core.Logger.Debug("run() called")
	core.Logger.Info("restore has been requested", "file", core.InFile)

	dump, unverified := openDump()
	if unverified != nil {
		core.Logger.Warn("dump signature not verified: anyone with your public key "+
			"could have made this file, use --verify-key to require a signature",
			"file", core.InFile, "reason", unverified.Message)
	}

	policies := core.RestorePolicies || core.OverwritePolicies
	// a forged policy can make a token its maker already has an admin token, and a
	// forged role is a way in
	if (policies || core.RestoreAuth) && unverified != nil {
		core.Logger.Error("policies and login methods are only restored from a dump with a verified signature, use --verify-key",
			"file", core.InFile, "reason", unverified.Message)
		os.Exit(1)
	}
	if !policies && len(dump.Policies) > 0 {
		if len(core.Paths) > 0 {
			core.Logger.Error("--path selects policies, which are only restored with --restore-policies or --overwrite-policies")
			os.Exit(1)
		}
		core.Logger.Info("not restoring the policies in the dump, use --restore-policies for that",
			"policies", len(dump.Policies))
	}
	if !core.RestoreAuth && len(dump.Auth) > 0 {
		if len(core.Paths) > 0 {
			core.Logger.Error("--path selects login methods, which are only restored with --restore-auth")
			os.Exit(1)
		}
		core.Logger.Info("not restoring the login methods in the dump, use --restore-auth for that",
			"methods", len(dump.Auth))
	}
	restore(dump)

	core.Logger.Debug("end of command")
}
