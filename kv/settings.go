package kv

import (
	"cmp"
	"fmt"
	"reflect"
	"strings"

	"github.com/PyratLabs/vault_dump/core"

	vault "github.com/hashicorp/vault/api"
)

// readSettings reads <mount>/config or <mount>/metadata/<secret>. It returns
// nil if that does not exist.
func readSettings(client *vault.Client, apiPath string) (*core.KvSettings, error) {
	sec, err := client.Logical().Read(apiPath)
	if err != nil || sec == nil {
		return nil, err
	}
	var s core.KvSettings
	if err := core.MarshalUnmarshal(sec.Data, &s); err != nil {
		return nil, err
	}
	if s.DeleteVersionAfter == "0s" { // the default
		s.DeleteVersionAfter = ""
	}
	if len(s.CustomMetadata) == 0 {
		s.CustomMetadata = nil
	}
	return &s, nil
}

// currentMetadataVersion returns the number a write of the metadata replaces in
// OpenBao; 0 means there is no such secret.
func currentMetadataVersion(client *vault.Client, apiPath string) (interface{}, error) {
	sec, err := client.Logical().Read(apiPath)
	if err != nil {
		return nil, fmt.Errorf("cannot read the current version, which metadata_cas_required needs: %w", err)
	}
	if sec == nil {
		return 0, nil
	}
	return sec.Data["current_metadata_version"], nil
}

// dumpSettings adds path to the skipped list when its settings cannot be read:
// a token that may only read the secrets still makes a dump of them.
func dumpSettings(client *vault.Client, apiPath string, path string, skipped *[]string) *core.KvSettings {
	s, err := readSettings(client, apiPath)
	if err != nil {
		core.Logger.Warn("cannot read settings, dumping without them", "path", path, "err", err)
		*skipped = append(*skipped, path+" (settings)")
	}
	return s
}

// restoreSettings writes the settings of a mount (isNew if this restore creates
// it) or a secret. What already exists keeps its own settings unless
// --overwrite-settings is used: a lower max_versions deletes old versions.
func restoreSettings(client *vault.Client, apiPath string, path string, dumped *core.KvSettings, isNew bool, isSecret bool, plan *core.Plan) error {
	if dumped == nil {
		return nil
	}
	isDefault := reflect.DeepEqual(*dumped, core.KvSettings{})
	if isDefault && (isNew || !core.OverwriteSettings) {
		return nil
	}

	var current *core.KvSettings
	if !isNew {
		var err error
		if current, err = readSettings(client, apiPath); err != nil {
			core.Logger.Error("cannot read settings to compare them", "path", path, "err", err)
			return err
		}
		switch {
		case current == nil && isDefault, reflect.DeepEqual(current, dumped):
			return nil
		case current != nil && !core.OverwriteSettings:
			core.Logger.Warn("settings differ from the dump, keeping them (--overwrite-settings replaces them)", "path", path)
			return nil
		}
	}
	if plan != nil {
		core.Logger.Info("would write settings", "path", path)
		return nil
	}

	// Vault keeps what is left out, so always send every setting
	payload := map[string]interface{}{
		"max_versions":         dumped.MaxVersions,
		"cas_required":         dumped.CasRequired,
		"delete_version_after": cmp.Or(dumped.DeleteVersionAfter, "0s"),
	}
	if isSecret {
		payload["custom_metadata"] = dumped.CustomMetadata
	}
	if dumped.MetadataCasRequired || current != nil && current.MetadataCasRequired { // not known to Vault
		payload["metadata_cas_required"] = dumped.MetadataCasRequired
	}
	_, err := client.Logical().Write(apiPath, payload)
	// like cas_required for the value, see RestoreKvPath
	if err != nil && strings.Contains(err.Error(), "metadata check-and-set parameter required") {
		if payload["metadata_cas"], err = currentMetadataVersion(client, apiPath); err == nil {
			_, err = client.Logical().Write(apiPath, payload)
		}
	}
	if err != nil {
		core.Logger.Error("failed to restore settings", "path", path, "err", err)
		return err
	}
	core.Logger.Info("restored settings", "path", path)
	return nil
}

// RestoreKvConfig restores the settings of a KV v2 mount. Call it before
// RestoreKvMount: delete_version_after only applies to versions written later.
func RestoreKvConfig(client *vault.Client, mount string, options map[string]string, config *core.KvSettings, newMount bool, plan *core.Plan) error {
	if !isV2(options) {
		if config != nil {
			core.Logger.Warn("mount is KV v1 now, which has no settings to restore", "mount", mount)
		}
		return nil
	}
	return restoreSettings(client, mount+"config", mount, config, newMount, false, plan)
}
