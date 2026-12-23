package transit

import (
	"fmt"
	"os"
	"strings"

	"github.com/PyratLabs/vault_dump/core"
	vault "github.com/hashicorp/vault/api"
)

type TransitSecretDump struct {
	Backup string `json:"backup"`
}

func DumpTransitMount(client *vault.Client, mount string, config *vault.MountOutput) core.MountDump {
	var keysPath string
	var outputPath core.PathDump
	var keyBackup TransitSecretDump

	var transitSecret struct {
		Keys []string `json:"keys"`
	}

	var transitKeyOptions struct {
		AllowBackup bool `json:"allow_plaintext_backup"`
	}

	core.Logger.Debug("dumpTransitMount() called")

	output := core.NewMountDump(mount, config)
	output.Version = 1

	keysPath = fmt.Sprintf("%skeys", mount)

	whole, selected := core.Select(mount)
	if !whole { // no need to list: a token may not be allowed to
		for _, p := range selected {
			if !strings.HasSuffix(p, "/") { // transit has no folders
				transitSecret.Keys = append(transitSecret.Keys, strings.TrimPrefix(p, mount))
			}
		}
	} else if transitKeys, tErr := client.Logical().List(keysPath); tErr != nil {
		core.Logger.Error("cannot list transit keys",
			"mount", mount, "err", tErr)
		os.Exit(1)
	} else if transitKeys != nil { // nil: the mount has no keys yet
		munErr := core.MarshalUnmarshal(transitKeys.Data, &transitSecret)
		if munErr != nil {
			core.Logger.Error("json marshal/unmarshal failed", "err", munErr)
		}
	}

	for _, k := range transitSecret.Keys {
		outputPath.Path = k
		rkey := fmt.Sprintf("%skeys/%s", mount, k)
		bkey := fmt.Sprintf("%sbackup/%s", mount, k)
		readKey, rErr := client.Logical().Read(rkey)
		if rErr != nil {
			core.Logger.Error("failed to read keys",
				"key", rkey, "err", rErr)
			os.Exit(1)
		}
		if readKey == nil {
			core.Logger.Warn("transit key not found, skipping", "key", rkey)
			output.Skipped = append(output.Skipped, mount+k)
			continue
		}

		ukMunErr := core.MarshalUnmarshal(readKey.Data, &transitKeyOptions)
		if ukMunErr != nil {
			core.Logger.Error("json marshal/unmarshal failed",
				"err", ukMunErr)
		}

		if transitKeyOptions.AllowBackup {
			core.Logger.Info("backing up transit key",
				"mount", mount, "key", k)
			backupKey, bErr := client.Logical().Read(bkey)
			if bErr != nil {
				core.Logger.Error("failed to backup key",
					"key", k, "err", bErr)
				os.Exit(1)
			}
			if backupKey == nil {
				core.Logger.Warn("transit key not found, skipping", "key", bkey)
				output.Skipped = append(output.Skipped, mount+k)
				continue
			}

			bMunErr := core.MarshalUnmarshal(backupKey.Data, &keyBackup)
			if bMunErr != nil {
				core.Logger.Error("json marshal/unmarshal failed",
					"err", bMunErr)
			}

			outputPath.Secrets = append(outputPath.Secrets, keyBackup)
		} else {
			core.Logger.Warn("transit key does not allow backups, skipping it",
				"mount", mount, "key", k)
			output.Skipped = append(output.Skipped, mount+k)
			continue
		}

		output.Paths = append(output.Paths, outputPath)
		outputPath.Secrets = nil
	}

	return output
}

func RestoreTransitKeys(client *vault.Client, mount string, path string, key map[string]interface{}, plan *core.Plan) error {
	var payload = make(map[string]interface{})
	var keyPath string

	core.Logger.Debug("restoreTransitKeys() called")

	for k, v := range key {
		payload[k] = v
	}
	keyPath = fmt.Sprintf("%srestore/%s", mount, path)

	// Vault answers a restore over an existing key with a 500, which the
	// client would retry for seconds, so check first
	if plan == nil || !plan.NewMount {
		existing, err := client.Logical().Read(fmt.Sprintf("%skeys/%s", mount, path))
		if err == nil && existing != nil {
			err := fmt.Errorf("transit key %s%s already exists, not overwriting it", mount, path)
			if plan != nil {
				core.Logger.Error("transit key already exists, restore would fail", "path", mount+path)
			} else {
				core.Logger.Error("failed to restore transit key", "path", keyPath, "err", err)
			}
			return err
		}
		if plan != nil && err != nil { // a restore needs no read access, so it still tries
			core.Logger.Error("cannot read transit key to check it", "path", mount+path, "err", err)
			return err
		}
	}
	if plan != nil {
		core.Logger.Info("would create transit key", "path", mount+path)
		plan.Create++
		return nil
	}

	_, wErr := client.Logical().Write(keyPath, payload)
	if wErr != nil {
		core.Logger.Error("failed to restore transit key",
			"path", keyPath, "err", wErr)
	} else {
		core.Logger.Info("restored key", "mount", mount, "path", path)
	}
	return wErr
}

// RestoreTransitMount returns every key that failed, and every key the dump
// lists without a backup of it, as dumps made up to v0.5.0 do. With a plan it
// only checks them.
func RestoreTransitMount(client *vault.Client, mount string, paths []core.PathDump, plan *core.Plan) (failed, skipped []string) {
	core.Logger.Debug("restoreTransitMount() called")
	var secret map[string]interface{}

	for _, p := range paths {
		if len(p.Secrets) == 0 {
			core.Logger.Warn("the dump has no backup of this transit key, skipping it",
				"mount", mount, "key", p.Path)
			skipped = append(skipped, mount+p.Path)
			continue
		}
		if plan == nil {
			core.Logger.Info("restoring secret path",
				"mount", mount, "path", p.Path)
		}
		for _, s := range p.Secrets {
			secret = s.(map[string]interface{})
			if err := RestoreTransitKeys(client, mount, p.Path, secret, plan); err != nil {
				failed = append(failed, mount+p.Path)
			}
		}
	}
	return failed, skipped
}
