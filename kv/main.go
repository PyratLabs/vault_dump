package kv

import (
	"os"
	"strings"

	"github.com/PyratLabs/vault_dump/core"

	vault "github.com/hashicorp/vault/api"
)

type KvSecretDump struct {
	Key   string      `json:"key"`
	Value interface{} `json:"value"`
}

// v2Path turns a full secret path into its KV v2 API path:
// ("apps/prod/", "apps/prod/db", "data") gives "apps/prod/data/db".
func v2Path(mount string, path string, kind string) string {
	return mount + kind + "/" + strings.TrimPrefix(path, mount)
}

// isV2 reports whether a kv mount's options say it is KV version 2.
func isV2(options map[string]string) bool {
	return options["version"] == "2"
}

// ListKvSecrets lists every secret under path, which is mount or a folder in it.
func ListKvSecrets(client *vault.Client, mount string, path string, v2 bool) []string {
	var outPaths []string
	var secretPaths struct {
		Paths []string `json:"keys"`
	}

	core.Logger.Debug("listKvSecrets() called")

	listPath := path
	if v2 {
		listPath = v2Path(mount, path, "metadata")
	}

	core.Logger.Debug("reading path", "path", listPath)
	keys, err := client.Logical().List(listPath)
	if err != nil {
		core.Logger.Error("could not list paths", "mount", mount,
			"path", listPath, "err", err)
		os.Exit(1)
	}
	if keys == nil { // nothing stored here, e.g. an empty mount
		return nil
	}

	munErr := core.MarshalUnmarshal(keys.Data, &secretPaths)
	if munErr != nil {
		core.Logger.Error("json marshal/unmarshal failed", "err", munErr)
	}

	for _, p := range secretPaths.Paths {
		if strings.HasSuffix(p, "/") {
			core.Logger.Debug("path found", "path", p)
			outPaths = append(outPaths, ListKvSecrets(client, mount, path+p, v2)...)
		} else {
			outPaths = append(outPaths, path+p)
		}
	}

	return outPaths
}

func DumpKvMount(client *vault.Client, mount string, config *vault.MountOutput) core.MountDump {
	var outputPath core.PathDump
	var outputSecret KvSecretDump

	core.Logger.Debug("dumpKvMount() called")

	v2 := isV2(config.Options)

	output := core.NewMountDump(mount, config)
	output.Version = 1
	if v2 {
		output.Version = 2
	}

	secList := ListKvSecrets(client, mount, mount, v2)

	core.Logger.Debug("secrets list generated", "secList", secList)

	for _, secPath := range secList {
		readPath := secPath
		if v2 {
			readPath = v2Path(mount, secPath, "data")
		}

		core.Logger.Info("backing up kv path", "mount", mount,
			"path", secPath, "version", output.Version)

		readsec, readerr := client.Logical().Read(readPath)
		if readerr != nil {
			core.Logger.Error("cannot read secret path",
				"path", readPath, "err", readerr)
			os.Exit(1)
		}
		if readsec == nil {
			core.Logger.Warn("secret not found, skipping", "path", readPath)
			output.Skipped = append(output.Skipped, secPath)
			continue
		}

		data := readsec.Data
		if v2 {
			// "data" is null when the latest version is deleted
			data, _ = readsec.Data["data"].(map[string]interface{})
			if data == nil { // restoring it would write {} and bring it back
				core.Logger.Warn("latest version is deleted, skipping", "path", readPath)
				output.Skipped = append(output.Skipped, secPath)
				continue
			}
		}

		outputPath.Path = secPath
		for k, v := range data {
			outputSecret.Key = k
			outputSecret.Value = v
			core.Logger.Debug("appending secret key-value pair", "key", k)
			outputPath.Secrets = append(outputPath.Secrets, outputSecret)
		}

		output.Paths = append(output.Paths, outputPath)
		outputPath.Secrets = nil
	}

	return output
}

func RestoreKvPath(client *vault.Client, mount string, path string, v2 bool, secrets []map[string]interface{}) error {
	var payload = make(map[string]interface{})
	writePath := path

	core.Logger.Debug("restoreKvPath() called")

	for _, s := range secrets {
		payload[s["key"].(string)] = s["value"]
	}

	if v2 {
		writePath = v2Path(mount, path, "data")
		payload = map[string]interface{}{"data": payload}
	}

	_, wErr := client.Logical().Write(writePath, payload)
	if wErr != nil {
		core.Logger.Error("failed to restore secret",
			"path", writePath, "err", wErr)
	} else {
		core.Logger.Info("restored kv secret", "mount", mount,
			"path", path, "v2", v2)
	}
	return wErr
}

// RestoreKvMount writes paths into a kv mount that has the given options.
// It returns every path that failed.
func RestoreKvMount(client *vault.Client, mount string, options map[string]string, paths []core.PathDump) (failed []string) {
	core.Logger.Debug("restoreKvMount() called")
	var secrets []map[string]interface{}
	v2 := isV2(options)

	for _, p := range paths {
		core.Logger.Info("restoring secret path",
			"mount", mount, "path", p.Path)
		for _, s := range p.Secrets {
			secrets = append(secrets, s.(map[string]interface{}))
		}
		if err := RestoreKvPath(client, mount, p.Path, v2, secrets); err != nil {
			failed = append(failed, p.Path)
		}

		secrets = nil
	}
	return failed
}
