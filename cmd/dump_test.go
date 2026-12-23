package cmd

import (
	"io"
	"os"
	"path/filepath"
	"testing"
)

func TestWriteFileReplacesTheOldDumpInsteadOfEmptyingIt(t *testing.T) {
	dir := t.TempDir()
	file, link := filepath.Join(dir, "dump"), filepath.Join(dir, "latest")
	if err := os.WriteFile(file, []byte("old"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("dump", link); err != nil {
		t.Skip("no symlinks here:", err)
	}
	old, err := os.Open(file)
	if err != nil {
		t.Fatal(err)
	}
	defer old.Close()

	if err := writeFile(link, []byte("new")); err != nil {
		t.Fatal(err)
	}

	// still readable through the open file: it was never truncated
	if got, _ := io.ReadAll(old); string(got) != "old" {
		t.Errorf("the old dump was changed in place, it now reads %q", got)
	}
	if got, _ := os.ReadFile(file); string(got) != "new" {
		t.Errorf("the symlink's target reads %q, want the new dump", got)
	}
	if info, err := os.Stat(file); err != nil || info.Mode().Perm() != 0600 {
		t.Errorf("want mode 0600, got %v (err %v)", info.Mode(), err)
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 2 {
		t.Errorf("want only the dump and its symlink, got %v", entries)
	}
}

func TestWriteFileFailureLeavesNoTemporaryFile(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "dump") // a directory cannot be written as a file
	if err := os.Mkdir(target, 0700); err != nil {
		t.Fatal(err)
	}
	if err := writeFile(target, []byte("new")); err == nil {
		t.Error("writing over a directory should fail")
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 1 {
		t.Errorf("temporary file left behind: %v", entries)
	}
}

func TestWriteFileToADevice(t *testing.T) {
	if err := writeFile(os.DevNull, []byte("new")); err != nil {
		t.Errorf("devices and pipes cannot be replaced, write to them directly: %v", err)
	}
}
