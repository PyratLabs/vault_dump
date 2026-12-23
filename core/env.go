package core

import (
	"os"
	"strings"
)

func init() {
	useBaoEnv()
	EPassPhrase = os.Getenv("VAULT_DUMP_PASSPHRASE")
	EVaultAddr = os.Getenv("VAULT_ADDR")
	EVaultToken = os.Getenv("VAULT_TOKEN")
}

// useBaoEnv makes OpenBao's BAO_* variables work, for us and for the Vault
// client, which only reads VAULT_*. As with the bao command, BAO_* wins, also
// when it is empty.
func useBaoEnv() {
	for _, env := range os.Environ() {
		name, value, _ := strings.Cut(env, "=")
		if rest, ok := strings.CutPrefix(name, "BAO_"); ok {
			os.Setenv("VAULT_"+rest, value)
		}
	}
}
