package passkey

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestPasswordAndPasskeyGuards(t *testing.T) {
	p := Profile{}
	if !p.AllowPassword() {
		t.Fatal("password login should be allowed by default")
	}
	if err := p.SetPasswordDisabled(true); !errors.Is(err, ErrNoCredentials) {
		t.Fatalf("disabling password without passkeys: got %v", err)
	}

	c := Credential{ID: []byte("key-1"), Name: "yubi"}
	if err := p.Add(c); err != nil {
		t.Fatal(err)
	}
	if err := p.Add(c); err == nil {
		t.Fatal("duplicate passkey should be rejected")
	}
	if err := p.SetPasswordDisabled(true); err != nil {
		t.Fatalf("disabling password with a passkey: %v", err)
	}
	if err := p.Remove([]byte("key-1")); !errors.Is(err, ErrLastCredential) {
		t.Fatalf("removing last passkey with password disabled: got %v", err)
	}
	if err := p.Add(Credential{ID: []byte("key-2")}); err != nil {
		t.Fatal(err)
	}
	if err := p.Remove([]byte("key-1")); err != nil {
		t.Fatalf("removing one of two passkeys: %v", err)
	}
	if len(p.Credentials) != 1 || string(p.Credentials[0].ID) != "key-2" {
		t.Fatalf("unexpected credentials: %+v", p.Credentials)
	}

	p.PasswordDisabled = false
	if err := p.Remove([]byte("key-2")); err != nil {
		t.Fatalf("removing last passkey with password allowed: %v", err)
	}
	if p.HasCredentials() {
		t.Fatal("credentials should be empty")
	}
}

func TestStoreRoundTrip(t *testing.T) {
	s := NewStore(filepath.Join(t.TempDir(), "passkeys"))
	got, err := s.Load("alice")
	if err != nil || got.HasCredentials() || !got.AllowPassword() || got.Name != "alice" {
		t.Fatalf("missing profile should be empty: %+v err=%v", got, err)
	}

	now := time.Now().UTC().Truncate(time.Second)
	p := Profile{PasswordDisabled: true, Credentials: []Credential{{
		ID: []byte("key-1"), PublicKey: []byte("pk"), Name: "yubi", RPID: "lumgr.example.com",
		CreatedAt: now, LastUsedAt: now, Transport: []string{"usb"},
	}}}
	if err := s.Save("alice", p); err != nil {
		t.Fatal(err)
	}

	got, err = s.Load("alice")
	if err != nil {
		t.Fatal(err)
	}
	if len(got.ID) == 0 {
		t.Fatal("store should generate a user handle")
	}
	if !got.PasswordDisabled || len(got.Credentials) != 1 || got.Credentials[0].Name != "yubi" || !got.Credentials[0].LastUsedAt.Equal(now) {
		t.Fatalf("round trip mismatch: %+v", got)
	}

	w := got.Credentials[0].webauthn()
	back := FromWebAuthn(&w, "yubi", "lumgr.example.com", now)
	if string(back.ID) != "key-1" || string(back.PublicKey) != "pk" || len(back.Transport) != 1 {
		t.Fatalf("webauthn conversion mismatch: %+v", back)
	}
	if creds := got.WebAuthnCredentials(); len(creds) != 1 || string(creds[0].ID) != "key-1" {
		t.Fatalf("WebAuthnCredentials mismatch: %+v", creds)
	}

	st, err := os.Stat(filepath.Join(s.dir, "alice.json"))
	if err != nil {
		t.Fatal(err)
	}
	if st.Mode().Perm() != 0600 {
		t.Fatalf("profile perm = %v, want 0600", st.Mode().Perm())
	}
}

func TestStoreRejectsBadUsernames(t *testing.T) {
	dir := t.TempDir()
	s := NewStore(filepath.Join(dir, "passkeys"))
	for _, name := range []string{"", "../etc/passwd", "a/b"} {
		if err := s.Save(name, Profile{}); err == nil {
			t.Fatalf("Save(%q) should fail", name)
		}
		if _, err := s.Load(name); err == nil {
			t.Fatalf("Load(%q) should fail", name)
		}
	}
	if err := s.Save("bob", Profile{}); err != nil {
		t.Fatal(err)
	}
	ents, _ := os.ReadDir(dir)
	if len(ents) != 1 {
		t.Fatalf("unexpected files written: %d", len(ents))
	}
}

func TestStoreFindByID(t *testing.T) {
	s := NewStore(filepath.Join(t.TempDir(), "passkeys"))
	alice := Profile{Credentials: []Credential{{ID: []byte("key-1"), Name: "yubi"}}}
	if err := s.Save("alice", alice); err != nil {
		t.Fatal(err)
	}
	if err := s.Save("bob", Profile{}); err != nil {
		t.Fatal(err)
	}
	// Unrelated and corrupt files must not break the lookup.
	if err := os.WriteFile(filepath.Join(s.dir, "notes.txt"), []byte("x"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(s.dir, "carol.json"), []byte("{not json"), 0600); err != nil {
		t.Fatal(err)
	}

	stored, _ := s.Load("alice")
	name, p, err := s.FindByID(stored.ID)
	if err != nil || name != "alice" || len(p.Credentials) != 1 || p.Name != "alice" || !equal(p.ID, stored.ID) {
		t.Fatalf("FindByID: name=%q err=%v profile=%+v", name, err, p)
	}
	for _, id := range [][]byte{nil, []byte("no-such-handle")} {
		if _, _, err := s.FindByID(id); !errors.Is(err, ErrNotFound) {
			t.Fatalf("FindByID(%q): err = %v, want ErrNotFound", id, err)
		}
	}
	empty := NewStore(filepath.Join(t.TempDir(), "missing"))
	if _, _, err := empty.FindByID([]byte("x")); !errors.Is(err, ErrNotFound) {
		t.Fatalf("FindByID on missing dir: err = %v", err)
	}
}
