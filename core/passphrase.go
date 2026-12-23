package core

import (
	"fmt"
	"os"
	"os/signal"
	"runtime"
	"strings"
	"syscall"

	"golang.org/x/term"
)

var (
	askPassphrase = promptPassphrase // replaced in tests
	prompted      = map[string]string{}
)

// passphrase returns the passphrase for a locked key file: from --passphrase,
// --passphrase-file, VAULT_DUMP_PASSPHRASE or a prompt, in that order.
func passphrase(keyfile string) (string, error) {
	if KeyPass != "" {
		return KeyPass, nil
	}
	if PassFile != "" {
		data, err := os.ReadFile(PassFile)
		if err != nil {
			return "", err
		}
		pass := strings.TrimSuffix(strings.TrimSuffix(string(data), "\n"), "\r")
		if pass == "" {
			return "", fmt.Errorf("passphrase file %s is empty", PassFile)
		}
		KeyPass = pass // a pipe, e.g. <(pass show key), can only be read once
		return pass, nil
	}
	if EPassPhrase != "" {
		return EPassPhrase, nil
	}

	if pass, ok := prompted[keyfile]; ok { // the same file for --key and --sign-key
		return pass, nil
	}
	pass, err := askPassphrase(keyfile)
	if err == nil {
		prompted[keyfile] = pass
	}
	return pass, err
}

func promptPassphrase(keyfile string) (string, error) {
	in := os.Stdin
	if InFile == Stdio && !term.IsTerminal(int(in.Fd())) { // stdin is the dump
		name := "/dev/tty"
		if runtime.GOOS == "windows" {
			name = "CONIN$"
		}
		if tty, err := os.OpenFile(name, os.O_RDWR, 0); err == nil {
			defer tty.Close()
			in = tty
		}
	}
	fd := int(in.Fd())
	if !term.IsTerminal(fd) { // e.g. cron: do not wait for an answer
		return "", fmt.Errorf("no passphrase specified " +
			"(--passphrase-file|VAULT_DUMP_PASSPHRASE|--passphrase) and no terminal to ask for it")
	}

	// ReadPassword turns off echo: turn it on again when interrupted
	state, err := term.GetState(fd)
	if err != nil {
		return "", err
	}
	interrupted := make(chan os.Signal, 1)
	signal.Notify(interrupted, os.Interrupt, syscall.SIGTERM)
	go func() {
		if _, ok := <-interrupted; ok {
			term.Restore(fd, state)
			fmt.Fprintln(os.Stderr)
			os.Exit(130)
		}
	}()
	defer func() {
		signal.Stop(interrupted)
		close(interrupted)
	}()

	fmt.Fprintf(os.Stderr, "Passphrase for %s: ", keyfile) // stdout may be piped
	pass, err := term.ReadPassword(fd)
	fmt.Fprintln(os.Stderr)
	if err != nil {
		return "", err
	}
	if len(pass) == 0 {
		return "", fmt.Errorf("no passphrase specified")
	}
	return string(pass), nil
}
