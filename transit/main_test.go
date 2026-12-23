package transit

import (
	"reflect"
	"testing"

	"github.com/PyratLabs/vault_dump/core"
	hclog "github.com/hashicorp/go-hclog"
)

func init() { core.Logger = hclog.NewNullLogger() }

// Dumps made up to v0.5.0 list keys that do not allow backups, without content.
func TestRestoreTransitMountReportsKeysWithoutBackup(t *testing.T) {
	failed, skipped := RestoreTransitMount(nil, "transit/", []core.PathDump{{Path: "k1"}})
	if len(failed) != 0 || !reflect.DeepEqual(skipped, []string{"transit/k1"}) {
		t.Errorf("got failed %v, skipped %v", failed, skipped)
	}
}
