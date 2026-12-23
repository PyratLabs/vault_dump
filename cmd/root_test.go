package cmd

import (
	"bytes"
	"strings"
	"testing"
)

func TestVersionFlag(t *testing.T) {
	var out bytes.Buffer
	rootCmd.SetOut(&out)
	rootCmd.SetErr(&out)
	t.Cleanup(func() { rootCmd.SetArgs(nil); rootCmd.SetOut(nil); rootCmd.SetErr(nil) })

	rootCmd.SetArgs([]string{"--version"})
	if err := rootCmd.Execute(); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(out.String(), "vault_dump development\n") {
		t.Errorf("--version printed %q", out.String())
	}

	// -v after a subcommand used to be ignored and start a full dump
	rootCmd.SetArgs([]string{"dump", "-v"})
	if err := rootCmd.Execute(); err == nil {
		t.Error("dump -v should be rejected as an unknown flag")
	}
}
