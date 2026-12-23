package core

import (
	"os"
	"testing"
)

func TestUseBaoEnv(t *testing.T) {
	for name, value := range map[string]string{
		"VAULT_ADDR": "http://vault", "BAO_ADDR": "http://bao", // both: OpenBao's wins
		"VAULT_TOKEN":  "vault-token",                // only Vault's
		"VAULT_CACERT": "", "BAO_CACERT": "/bao.pem", // only OpenBao's
		"VAULT_NAMESPACE": "team", "BAO_NAMESPACE": "", // set to nothing, as the bao command does
	} {
		t.Setenv(name, value)
	}
	useBaoEnv()
	for name, want := range map[string]string{"VAULT_ADDR": "http://bao", "VAULT_TOKEN": "vault-token", "VAULT_CACERT": "/bao.pem", "VAULT_NAMESPACE": ""} {
		if got := os.Getenv(name); got != want {
			t.Errorf("%s: got %q, want %q", name, got, want)
		}
	}
}
