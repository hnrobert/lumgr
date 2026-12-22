package config

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/hnrobert/lumgr/internal/resmon"
)

type RegistrationMode string

const (
	RegistrationClosed RegistrationMode = "closed"
	RegistrationInvite RegistrationMode = "invite"
	RegistrationOpen   RegistrationMode = "open"

	defaultRegistration = RegistrationInvite
)

// SSHAuthConfig selects which SSH login methods sshd accepts. The zero value
// means "not configured" and resolves to both methods enabled (sshd default).
type SSHAuthConfig struct {
	Pubkey   bool `json:"pubkey"`
	Password bool `json:"password"`
}

func (c SSHAuthConfig) IsZero() bool {
	return !c.Pubkey && !c.Password
}

// WithDefaults returns the effective config for unset values.
func (c SSHAuthConfig) WithDefaults() SSHAuthConfig {
	if c.IsZero() {
		return SSHAuthConfig{Pubkey: true, Password: true}
	}
	return c
}

type Config struct {
	UpdatedAt        time.Time        `json:"updated_at"`
	RegistrationMode RegistrationMode `json:"registration_mode"`
	DefaultGroups    []string         `json:"default_groups"`
	// SSHAuth is the admin-selected SSH login policy (public key / password).
	SSHAuth SSHAuthConfig `json:"ssh_auth"`
	// SSHAuthError holds the last failure to apply SSHAuth to the host sshd.
	SSHAuthError string `json:"ssh_auth_error,omitempty"`
	// LumgrWhatEdits stores the markdown shown on the Personal Settings page
	LumgrWhatEdits string        `json:"lumgr_user_notice,omitempty"`
	ResmonConfig   resmon.Config `json:"resmon_config"`
}

type Store struct {
	mu   sync.Mutex
	path string
}

func NewStore(path string) *Store {
	return &Store{path: path}
}

func DefaultPath() string {
	return filepath.Join("/lumgr_data", "config.json")
}

func (s *Store) Ensure() error {
	s.mu.Lock()
	defer s.mu.Unlock()

	_ = os.MkdirAll(filepath.Dir(s.path), 0777)
	_ = applyOwnership(filepath.Dir(s.path), true)

	if _, err := os.Stat(s.path); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			_ = s.saveLocked(Config{UpdatedAt: time.Now().UTC(), RegistrationMode: defaultRegistration})
		}
	}
	_ = applyOwnership(s.path, false)
	return nil
}

func (s *Store) Get() (Config, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	cfg, err := s.getLocked()
	if err != nil {
		return Config{}, err
	}
	if cfg.RegistrationMode == "" {
		cfg.RegistrationMode = defaultRegistration
	}
	if cfg.ResmonConfig.IsZero() {
		cfg.ResmonConfig = resmon.DefaultConfig()
	} else {
		cfg.ResmonConfig = cfg.ResmonConfig.WithDefaults()
	}
	cfg.SSHAuth = cfg.SSHAuth.WithDefaults()
	return cfg, nil
}

// SetSSHAuth stores the SSH login methods. At least one must stay enabled.
func (s *Store) SetSSHAuth(auth SSHAuthConfig) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if auth.IsZero() {
		return errors.New("at least one SSH login method must be enabled")
	}

	cfg, _ := s.getLocked()
	cfg.UpdatedAt = time.Now().UTC()
	cfg.SSHAuth = auth
	return s.saveLocked(cfg)
}

// SetSSHAuthError records whether the stored SSHAuth was applied to the host sshd.
func (s *Store) SetSSHAuthError(msg string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	cfg, _ := s.getLocked()
	cfg.SSHAuthError = msg
	return s.saveLocked(cfg)
}

func (s *Store) SetResmonConfig(rc resmon.Config) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	cfg, _ := s.getLocked()
	cfg.ResmonConfig = rc.WithDefaults()
	cfg.UpdatedAt = time.Now().UTC()
	return s.saveLocked(cfg)
}

func (s *Store) SetRegistrationMode(mode RegistrationMode) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if mode != RegistrationClosed && mode != RegistrationInvite && mode != RegistrationOpen {
		return errors.New("invalid registration mode")
	}

	cfg, _ := s.getLocked()
	cfg.UpdatedAt = time.Now().UTC()
	cfg.RegistrationMode = mode
	return s.saveLocked(cfg)
}

func (s *Store) SetDefaultGroups(groups []string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	cfg, _ := s.getLocked()
	cfg.DefaultGroups = groups
	cfg.UpdatedAt = time.Now().UTC()
	return s.saveLocked(cfg)
}

// SetLumgrUserNotice stores the markdown string used in the users' Personal Settings page "Notice" block.
func (s *Store) SetLumgrUserNotice(md string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	cfg, _ := s.getLocked()
	cfg.LumgrWhatEdits = md
	cfg.UpdatedAt = time.Now().UTC()
	return s.saveLocked(cfg)
}

// GetLumgrWhatEdits returns the stored markdown or empty string if not set.
func (s *Store) GetLumgrWhatEdits() (string, error) {
	cfg, err := s.Get()
	if err != nil {
		return "", err
	}
	return cfg.LumgrWhatEdits, nil
}

func (s *Store) getLocked() (Config, error) {
	b, err := os.ReadFile(s.path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return Config{RegistrationMode: defaultRegistration}, nil
		}
		return Config{}, err
	}
	if len(b) == 0 {
		return Config{RegistrationMode: defaultRegistration}, nil
	}
	var cfg Config
	if err := json.Unmarshal(b, &cfg); err != nil {
		return Config{}, err
	}
	if cfg.RegistrationMode == "" {
		cfg.RegistrationMode = defaultRegistration
	}
	if cfg.ResmonConfig.IsZero() {
		cfg.ResmonConfig = resmon.DefaultConfig()
	} else {
		cfg.ResmonConfig = cfg.ResmonConfig.WithDefaults()
	}
	cfg.SSHAuth = cfg.SSHAuth.WithDefaults()
	return cfg, nil
}

func (s *Store) saveLocked(cfg Config) error {
	if err := os.MkdirAll(filepath.Dir(s.path), 0777); err != nil {
		return err
	}
	_ = applyOwnership(filepath.Dir(s.path), true)

	b, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	b = append(b, '\n')
	p := s.path
	tmp := p + ".tmp"
	if err := os.WriteFile(tmp, b, 0666); err != nil {
		return err
	}
	_ = applyOwnership(tmp, false)
	if err := os.Rename(tmp, p); err != nil {
		return err
	}
	_ = applyOwnership(p, false)
	return nil
}

func applyOwnership(path string, isDir bool) error {
	mode := os.FileMode(0666)
	if isDir {
		mode = 0777
	}
	return os.Chmod(path, mode)
}
