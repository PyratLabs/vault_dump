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
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"time"

	"filippo.io/age"
	"github.com/ProtonMail/gopenpgp/v2/crypto"
	auth "github.com/PyratLabs/vault_dump/auth"
	core "github.com/PyratLabs/vault_dump/core"
	kv "github.com/PyratLabs/vault_dump/kv"
	policy "github.com/PyratLabs/vault_dump/policy"
	transit "github.com/PyratLabs/vault_dump/transit"
	"github.com/spf13/cobra"
)

// dumpCmd represents the dump command
var dumpCmd = &cobra.Command{
	Use:   "dump",
	Short: "Dump Vault to an encrypted JSON file",
	Run: func(cmd *cobra.Command, args []string) {
		runDump()
	},
}

func init() {
	rootCmd.AddCommand(dumpCmd)

	dumpCmd.PersistentFlags().StringSliceVarP(&core.KeyFile, "key", "k",
		nil, "gpg or age key file(s) to use for encryption")

	dumpCmd.PersistentFlags().StringVarP(&core.OutFile, "file", "f",
		"", "output file for dump, - for stdout")

	addPassphraseFlags(dumpCmd)

	dumpCmd.PersistentFlags().StringVar(&core.SignKey, "sign-key", "",
		"gpg private key to sign the dump with, also for age (check it with restore --verify-key)")

	dumpCmd.PersistentFlags().StringArrayVar(&core.Paths, "path", nil, core.PathUsage)
}

func dump() ([]byte, summary) {
	var dumpOut core.VaultDump
	var sum summary
	core.Logger.Debug("dump() called")

	client, err := core.Authenticate()
	if err != nil {
		core.Logger.Error("failed to create vault client", "err", err)
		os.Exit(1)
	}

	core.Logger.Debug("reading mounts")
	dumpOut.Address = core.VaultAddr
	dumpOut.Timestamp = time.Now().Unix()

	mounts, err := client.Sys().ListMounts()

	if err != nil {
		core.Logger.Error("could not read mounts", "VaultAddr", core.VaultAddr, "err", err)
		os.Exit(1)
	} else {
		core.Logger.Info("connected to vault", "VaultAddr", core.VaultAddr)
		for path, mount := range mounts {
			core.Logger.Debug("mount found",
				"path", path,
				"type", mount.Type,
				"options", mount.Options,
				"config", mount.Config)

			if whole, selected := core.Select(path); !whole && len(selected) == 0 {
				continue
			}

			switch mount.Type {
			case "kv":
				core.Logger.Info("performing kv dump", "path", path)
				m := kv.DumpKvMount(client, path, mount)
				dumpOut.Mounts = append(dumpOut.Mounts, m)
				sum.secrets += len(m.Paths)
				sum.skipped = append(sum.skipped, m.Skipped...)
			case "transit":
				core.Logger.Info("performing transit key dump", "path", path)
				m := transit.DumpTransitMount(client, path, mount)
				dumpOut.Mounts = append(dumpOut.Mounts, m)
				sum.transitKeys += len(m.Paths)
				sum.skipped = append(sum.skipped, m.Skipped...)
			case "system", "identity", "cubbyhole", "agent_registry",
				"ns_system", "ns_identity", "ns_cubbyhole", "ns_agent_registry":
				// every Vault has these: as skipped mounts they would hide the real ones
				core.Logger.Debug("built-in mount not dumped", "path", path)
			default:
				core.Logger.Warn("mount type not supported",
					"path", path, "mount.Type", mount.Type)
				sum.skipped = append(sum.skipped, path)
			}
		}
	}
	sum.mounts = len(dumpOut.Mounts)

	policies, skipped := policy.Dump(client)
	dumpOut.Policies = policies
	sum.policies = len(policies)
	sum.skipped = append(sum.skipped, skipped...)

	methods, accessors, skipped := auth.Dump(client)
	dumpOut.Auth = methods
	dumpOut.Accessors = accessors
	sum.logins = auth.CountRoles(methods)
	sum.skipped = append(sum.skipped, skipped...)

	dumpOut.Skipped = append([]string{}, sum.skipped...) // not nil: it is recorded
	dumpOut.Only = core.Paths
	if err := core.CheckPaths(dumpOut); err != nil {
		core.Logger.Error("not writing a dump", "err", err)
		os.Exit(1)
	}

	jsonOut, err := json.Marshal(dumpOut)
	if err != nil {
		core.Logger.Error("cannot marshal vault dump", "err", err)
		os.Exit(1)
	}

	return jsonOut, sum
}

func encryptGPG(jsonOut []byte, signer *crypto.KeyRing) (string, error) {
	out, err := core.KeyRing.Encrypt(crypto.NewPlainMessage(jsonOut), signer)
	if err != nil {
		return "", err
	}
	return out.GetArmored()
}

// writeFile replaces path in one step, so that a failed write (a full disk)
// leaves the dump that was there before.
func writeFile(path string, data []byte) error {
	if path == core.Stdio {
		_, err := os.Stdout.Write(data)
		return err
	}
	if target, err := filepath.EvalSymlinks(path); err == nil {
		path = target // replace the file, not the link to it
	}
	if info, err := os.Stat(path); err == nil && !info.Mode().IsRegular() {
		return os.WriteFile(path, data, 0600) // e.g. /dev/stdout
	}

	tmp, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".*") // mode 0600
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name()) // fails once renamed: fine
	_, err = tmp.Write(data)
	if err == nil {
		err = tmp.Sync()
	}
	if err = errors.Join(err, tmp.Close()); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

func runDump() {
	core.Logger = core.CreateLogger("vault_dump", core.Debug, core.LogFmt)

	core.Logger.Debug("core.Logger created")
	core.Logger.Debug("run() called")

	if core.KeyFile == nil {
		core.Logger.Debug("empty key file path string",
			"file", core.KeyFile)
		core.Logger.Error("at least one key (--key|-k) is required to encrypt")
		os.Exit(1)
	}

	if core.OutFile == "" {
		core.Logger.Error("output file path required (--file|-f)")
		os.Exit(1)
	}

	core.Logger.Info("dump has been requested", "file", core.OutFile)

	useAge, err := core.UsesAgeKeys()
	if err != nil {
		core.Logger.Error("unable to use keys", "err", err)
		os.Exit(1)
	}
	var recipients []age.Recipient
	if useAge {
		recipients, err = core.LoadAgeRecipients()
		if err != nil {
			core.Logger.Error("unable to load age keys", "err", err)
			os.Exit(1)
		}
	} else {
		core.KeyRing = core.LoadKey()
	}
	var signer *crypto.KeyRing // nil: the dump is not signed
	if core.SignKey != "" {
		signer = core.LoadSigningKey()
	}
	jsonOut, sum := dump()

	core.Logger.Debug("starting encryption of json", "signed", signer != nil, "age", useAge)

	var output string
	if useAge {
		output, err = core.EncryptAge(jsonOut, recipients, signer)
	} else {
		output, err = encryptGPG(jsonOut, signer)
	}
	if err != nil {
		core.Logger.Error("failed to encrypt dump output", "err", err)
		os.Exit(1)
	} else {
		core.Logger.Info("encrypted json file with keys",
			"keys", core.KeyFile)
	}

	wOErr := writeFile(core.OutFile, []byte(output))
	if wOErr != nil {
		core.Logger.Error("failed to write output file",
			"file", core.OutFile, "err", wOErr)
		os.Exit(1)
	} else {
		core.Logger.Info("backup file written",
			"file", core.OutFile)
	}
	sum.log("dump summary")

	core.Logger.Debug("end of command")
}
