package sshd

import (
	"os"
	"path/filepath"
	"testing"
)

func TestSetBlockPrependsWhenMissing(t *testing.T) {
	got := setBlock("Port 22\nPasswordAuthentication yes\n", AuthOptions{Pubkey: true})
	want := beginMarker + "\nPubkeyAuthentication yes\nPasswordAuthentication no\n" + endMarker + "\nPort 22\nPasswordAuthentication yes\n"
	if got != want {
		t.Fatalf("got:\n%s\nwant:\n%s", got, want)
	}
}

func TestSetBlockReplacesExisting(t *testing.T) {
	content := beginMarker + "\nPubkeyAuthentication yes\nPasswordAuthentication yes\n" + endMarker + "\nPort 22\n"
	got := setBlock(content, AuthOptions{Password: true})
	want := beginMarker + "\nPubkeyAuthentication no\nPasswordAuthentication yes\n" + endMarker + "\nPort 22\n"
	if got != want {
		t.Fatalf("got:\n%s\nwant:\n%s", got, want)
	}
}

func TestWriteConfigUsesDropin(t *testing.T) {
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, "sshd_config.d"), 0755); err != nil {
		t.Fatal(err)
	}
	main := filepath.Join(dir, "sshd_config")
	mainContent := "Include sshd_config.d/*.conf\nPasswordAuthentication yes\n"
	if err := os.WriteFile(main, []byte(mainContent), 0644); err != nil {
		t.Fatal(err)
	}

	changed, err := WriteConfig(main, AuthOptions{Pubkey: true})
	if err != nil || !changed {
		t.Fatalf("changed=%v err=%v", changed, err)
	}
	b, _ := os.ReadFile(filepath.Join(dir, "sshd_config.d", DropinName))
	if string(b) != beginMarker+"\nPubkeyAuthentication yes\nPasswordAuthentication no\n"+endMarker+"\n" {
		t.Fatalf("unexpected drop-in:\n%s", b)
	}
	mb, _ := os.ReadFile(main)
	if string(mb) != mainContent {
		t.Fatalf("main config should be untouched:\n%s", mb)
	}

	changed, err = WriteConfig(main, AuthOptions{Pubkey: true})
	if err != nil || changed {
		t.Fatalf("second write should be a no-op: changed=%v err=%v", changed, err)
	}
}

func TestWriteConfigEditsMainFileWithoutDropin(t *testing.T) {
	main := filepath.Join(t.TempDir(), "sshd_config")
	if err := os.WriteFile(main, []byte("PasswordAuthentication yes\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := WriteConfig(main, AuthOptions{Pubkey: true}); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(main)
	if string(b) != beginMarker+"\nPubkeyAuthentication yes\nPasswordAuthentication no\n"+endMarker+"\nPasswordAuthentication yes\n" {
		t.Fatalf("unexpected config:\n%s", b)
	}
	st, _ := os.Stat(main)
	if st.Mode().Perm() != 0600 {
		t.Fatalf("perm changed: %v", st.Mode().Perm())
	}
}
