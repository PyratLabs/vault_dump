package core

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestPassphrase(t *testing.T) {
	dir := t.TempDir()
	file := func(name, content string) string {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	tests := []struct {
		name            string
		flag, file, env string
		want, err       string
	}{
		{name: "flag before the environment", flag: "flag", env: "env", want: "flag"},
		{name: "file before the environment", file: file("a", "file\n"), env: "env", want: "file"},
		{name: "environment before the prompt", env: "env", want: "env"},
		{name: "prompt", want: "typed for me.asc"},
		{name: "only one line break is removed", file: file("b", " pass phrase \n\n"), want: " pass phrase \n"},
		{name: "Windows line break", file: file("c", "file\r\n"), want: "file"},
		{name: "no line break", file: file("d", "file"), want: "file"},
		{name: "empty file does not fall back", file: file("e", "\n"), env: "env", err: "is empty"},
		{name: "missing file does not fall back", file: filepath.Join(dir, "none"), env: "env", err: "none"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			setPassphrase(t, tt.flag, tt.file, tt.env)
			got, err := passphrase("me.asc")
			if tt.err != "" {
				if err == nil || !strings.Contains(err.Error(), tt.err) {
					t.Errorf("want an error with %q, got %q, %v", tt.err, got, err)
				}
				return
			}
			if err != nil || got != tt.want {
				t.Errorf("got %q, %v; want %q", got, err, tt.want)
			}
		})
	}
}

// setPassphrase sets the ways to give one and replaces the prompt.
func setPassphrase(t *testing.T, flag, file, env string) (prompts *int) {
	oldPass, oldFile, oldEnv, oldAsk := KeyPass, PassFile, EPassPhrase, askPassphrase
	KeyPass, PassFile, EPassPhrase, prompted = flag, file, env, map[string]string{}
	prompts = new(int)
	askPassphrase = func(keyfile string) (string, error) {
		*prompts++
		if keyfile == "fail" {
			return "", errors.New("no terminal")
		}
		return "typed for " + keyfile, nil
	}
	t.Cleanup(func() { KeyPass, PassFile, EPassPhrase, askPassphrase = oldPass, oldFile, oldEnv, oldAsk })
	return prompts
}

func TestPassphraseIsAskedOncePerKey(t *testing.T) {
	prompts := setPassphrase(t, "", "", "")
	for _, key := range []string{"a", "b", "a"} { // e.g. the same file for --key and --sign-key
		if got, err := passphrase(key); err != nil || got != "typed for "+key {
			t.Errorf("%s: got %q, %v", key, got, err)
		}
	}
	if *prompts != 2 {
		t.Errorf("asked %d times for 2 keys", *prompts)
	}
	if _, err := passphrase("fail"); err == nil {
		t.Error("a failed prompt must be an error")
	}
}

// e.g. --passphrase-file <(pass show key), with a locked --key and --sign-key
func TestPassphraseFileIsReadOnce(t *testing.T) {
	path := filepath.Join(t.TempDir(), "pass")
	if err := os.WriteFile(path, []byte("file\n"), 0600); err != nil {
		t.Fatal(err)
	}
	setPassphrase(t, "", path, "")
	for range 2 {
		if got, err := passphrase("me.asc"); err != nil || got != "file" {
			t.Errorf("got %q, %v", got, err)
		}
		os.Remove(path)
	}
}

// go test can pass on your terminal: no test may wait for an answer
func init() { os.Stdin, _ = os.Open(os.DevNull) }

func TestPromptNeedsATerminal(t *testing.T) {
	if _, err := promptPassphrase("me.asc"); err == nil || !strings.Contains(err.Error(), "--passphrase-file") {
		t.Errorf("want an error that says how to give a passphrase, got %v", err)
	}
}
