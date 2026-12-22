// Package passkey stores per-user WebAuthn credentials and the user's choice
// of whether password login is allowed.
package passkey

import (
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"

	"github.com/hnrobert/lumgr/internal/hostfs"
	"github.com/hnrobert/lumgr/internal/usermgr"
)

var (
	// ErrNoCredentials is returned when password login is being disabled
	// without any passkey to sign in with.
	ErrNoCredentials = errors.New("add a passkey before disabling password login")
	// ErrLastCredential is returned when removing the last passkey while
	// password login is disabled.
	ErrLastCredential = errors.New("re-enable password login before removing the last passkey")
)

// Credential is the persisted form of a registered passkey (public key only).
type Credential struct {
	ID              []byte   `json:"id"`
	PublicKey       []byte   `json:"public_key"`
	AttestationType string   `json:"attestation_type"`
	Transport       []string `json:"transport,omitempty"`
	UserPresent     bool     `json:"user_present"`
	UserVerified    bool     `json:"user_verified"`
	BackupEligible  bool     `json:"backup_eligible"`
	BackupState     bool     `json:"backup_state"`
	AAGUID          []byte   `json:"aaguid,omitempty"`
	SignCount       uint32   `json:"sign_count"`
	CloneWarning    bool     `json:"clone_warning"`
	Attachment      string   `json:"attachment,omitempty"`

	// Name is the label the user gave the passkey.
	Name       string    `json:"name"`
	RPID       string    `json:"rp_id"`
	CreatedAt  time.Time `json:"created_at"`
	LastUsedAt time.Time `json:"last_used_at,omitempty"`
}

// Profile is the passkey state of one user. The zero value allows password
// login and holds no credentials.
type Profile struct {
	// Name is the account name. It is filled in by the store and not persisted.
	Name string `json:"-"`
	// ID is the stable WebAuthn user handle.
	ID []byte `json:"id"`
	// PasswordDisabled is set when the user opted out of password login.
	PasswordDisabled bool         `json:"password_disabled,omitempty"`
	Credentials      []Credential `json:"credentials,omitempty"`
}

func (p Profile) AllowPassword() bool  { return !p.PasswordDisabled }
func (p Profile) HasCredentials() bool { return len(p.Credentials) > 0 }

// SetPasswordDisabled applies the password-login choice, keeping at least
// one usable sign-in method.
func (p *Profile) SetPasswordDisabled(disabled bool) error {
	if disabled && !p.HasCredentials() {
		return ErrNoCredentials
	}
	p.PasswordDisabled = disabled
	return nil
}

// Remove deletes the credential with the given ID, keeping at least one
// usable sign-in method.
func (p *Profile) Remove(id []byte) error {
	if len(id) == 0 {
		return nil
	}
	if p.PasswordDisabled && len(p.Credentials) == 1 && equal(p.Credentials[0].ID, id) {
		return ErrLastCredential
	}
	kept := p.Credentials[:0]
	for _, c := range p.Credentials {
		if !equal(c.ID, id) {
			kept = append(kept, c)
		}
	}
	p.Credentials = kept
	return nil
}

// Add appends a credential, rejecting duplicates.
func (p *Profile) Add(c Credential) error {
	for _, e := range p.Credentials {
		if equal(e.ID, c.ID) {
			return errors.New("this passkey is already registered")
		}
	}
	p.Credentials = append(p.Credentials, c)
	return nil
}

// Track updates the stored counter and flags of a credential after a
// successful login. It reports whether the credential was found.
func (p *Profile) Track(c Credential, now time.Time) bool {
	for i := range p.Credentials {
		if equal(p.Credentials[i].ID, c.ID) {
			p.Credentials[i].SignCount = c.SignCount
			p.Credentials[i].CloneWarning = c.CloneWarning
			p.Credentials[i].BackupState = c.BackupState
			p.Credentials[i].LastUsedAt = now
			return true
		}
	}
	return false
}

// WebAuthnID, WebAuthnName, WebAuthnDisplayName and WebAuthnCredentials
// implement webauthn.User.
func (p Profile) WebAuthnID() []byte          { return p.ID }
func (p Profile) WebAuthnName() string        { return p.Name }
func (p Profile) WebAuthnDisplayName() string { return p.Name }
func (p Profile) WebAuthnCredentials() []webauthn.Credential {
	out := make([]webauthn.Credential, 0, len(p.Credentials))
	for _, c := range p.Credentials {
		out = append(out, c.webauthn())
	}
	return out
}

// NewID returns a fresh random WebAuthn user handle.
func NewID() ([]byte, error) {
	id := make([]byte, 32)
	if _, err := rand.Read(id); err != nil {
		return nil, err
	}
	return id, nil
}

func (c Credential) webauthn() webauthn.Credential {
	w := webauthn.Credential{
		ID:              c.ID,
		PublicKey:       c.PublicKey,
		AttestationType: c.AttestationType,
		Flags: webauthn.CredentialFlags{
			UserPresent:    c.UserPresent,
			UserVerified:   c.UserVerified,
			BackupEligible: c.BackupEligible,
			BackupState:    c.BackupState,
		},
		Authenticator: webauthn.Authenticator{
			AAGUID:       c.AAGUID,
			SignCount:    c.SignCount,
			CloneWarning: c.CloneWarning,
			Attachment:   protocol.AuthenticatorAttachment(c.Attachment),
		},
	}
	for _, t := range c.Transport {
		w.Transport = append(w.Transport, protocol.AuthenticatorTransport(t))
	}
	return w
}

// FromWebAuthn converts a credential verified by the library into its
// persisted form.
func FromWebAuthn(w *webauthn.Credential, name, rpID string, now time.Time) Credential {
	c := Credential{
		ID:              w.ID,
		PublicKey:       w.PublicKey,
		AttestationType: w.AttestationType,
		UserPresent:     w.Flags.UserPresent,
		UserVerified:    w.Flags.UserVerified,
		BackupEligible:  w.Flags.BackupEligible,
		BackupState:     w.Flags.BackupState,
		AAGUID:          w.Authenticator.AAGUID,
		SignCount:       w.Authenticator.SignCount,
		CloneWarning:    w.Authenticator.CloneWarning,
		Attachment:      string(w.Authenticator.Attachment),
		Name:            name,
		RPID:            rpID,
		CreatedAt:       now,
		LastUsedAt:      now,
	}
	for _, t := range w.Transport {
		c.Transport = append(c.Transport, string(t))
	}
	return c
}

func equal(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// Store persists one profile per user under dir/<username>.json.
type Store struct {
	mu  sync.Mutex
	dir string
}

// DefaultDir is where profiles live inside the data directory.
func DefaultDir() string {
	return filepath.Join("/lumgr_data", "passkeys")
}

func NewStore(dir string) *Store {
	return &Store{dir: dir}
}

func (s *Store) path(username string) (string, error) {
	if !usermgr.ValidUsername(username) {
		return "", fmt.Errorf("invalid username %q", username)
	}
	return filepath.Join(s.dir, username+".json"), nil
}

// Load returns the stored profile, or an empty one when none exists.
func (s *Store) Load(username string) (Profile, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	path, err := s.path(username)
	if err != nil {
		return Profile{}, err
	}
	b, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return Profile{Name: username}, nil
		}
		return Profile{}, err
	}
	var p Profile
	if err := json.Unmarshal(b, &p); err != nil {
		return Profile{}, fmt.Errorf("corrupt passkey profile for %s: %w", username, err)
	}
	p.Name = username
	return p, nil
}

// ErrNotFound is returned when no profile matches a user handle.
var ErrNotFound = errors.New("passkey profile not found")

// FindByID returns the username and profile owning a WebAuthn user handle.
// It scans the stored profiles, since a usernameless login only knows the handle.
func (s *Store) FindByID(id []byte) (string, Profile, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if len(id) == 0 {
		return "", Profile{}, ErrNotFound
	}
	ents, err := os.ReadDir(s.dir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return "", Profile{}, ErrNotFound
		}
		return "", Profile{}, err
	}
	for _, e := range ents {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		b, err := os.ReadFile(filepath.Join(s.dir, e.Name()))
		if err != nil {
			continue
		}
		var p Profile
		if json.Unmarshal(b, &p) != nil || len(p.ID) == 0 {
			continue
		}
		if equal(p.ID, id) {
			p.Name = strings.TrimSuffix(e.Name(), ".json")
			return p.Name, p, nil
		}
	}
	return "", Profile{}, ErrNotFound
}

// Save writes the profile atomically. A profile ID is generated when missing.
func (s *Store) Save(username string, p Profile) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	path, err := s.path(username)
	if err != nil {
		return err
	}
	if len(p.ID) == 0 {
		if p.ID, err = NewID(); err != nil {
			return err
		}
	}
	if err := os.MkdirAll(s.dir, 0700); err != nil {
		return err
	}
	b, err := json.MarshalIndent(p, "", "  ")
	if err != nil {
		return err
	}
	// Only public keys are stored, but the password-login switch must not be
	// writable by other host users, so the file stays root-only.
	return hostfs.WriteFileAtomic(path, append(b, '\n'), 0600)
}
