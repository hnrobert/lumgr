package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestMakeDataDirWritableSkipsPasskeys(t *testing.T) {
	dir := t.TempDir()
	passkeys := filepath.Join(dir, "passkeys")

	for _, d := range []string{filepath.Join(dir, "logs"), passkeys, filepath.Join(passkeys, "nested")} {
		if err := os.MkdirAll(d, 0700); err != nil {
			t.Fatal(err)
		}
	}
	protected := []string{
		filepath.Join(passkeys, "alice.json"),
		filepath.Join(passkeys, "nested", "bob.json"),
	}
	open := []string{
		filepath.Join(dir, "config.json"),
		filepath.Join(dir, "logs", "lumgr.log"),
	}
	for _, f := range append(append([]string{}, protected...), open...) {
		if err := os.WriteFile(f, []byte("{}"), 0600); err != nil {
			t.Fatal(err)
		}
	}

	if err := makeDataDirWritable(dir); err != nil {
		t.Fatal(err)
	}

	perm := func(p string) os.FileMode {
		st, err := os.Stat(p)
		if err != nil {
			t.Fatal(err)
		}
		return st.Mode().Perm()
	}
	// Everything else is opened up to all users.
	for _, d := range []string{dir, filepath.Join(dir, "logs")} {
		if got := perm(d); got&0007 != 0007 || got&0077 != 0077 {
			t.Errorf("%s: perm %o, want group/other writable", d, got)
		}
	}
	for _, f := range open {
		if got := perm(f); got&0006 != 0006 || got&0066 != 0066 {
			t.Errorf("%s: perm %o, want group/other writable", f, got)
		}
	}
	// Passkey profiles keep the password-login switch and stay root-only.
	for _, p := range append([]string{passkeys, filepath.Join(passkeys, "nested")}, protected...) {
		if got := perm(p); got&0077 != 0 {
			t.Errorf("%s: perm %o, want no group/other access", p, got)
		}
	}
}
