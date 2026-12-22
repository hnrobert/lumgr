// Package sshd manages the host sshd authentication policy (public key /
// password login) and reloads the host sshd service so changes take effect.
package sshd

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/hnrobert/lumgr/internal/hostfs"
	"github.com/hnrobert/lumgr/internal/logger"
)

const (
	// ConfigPath is the host sshd config, bind-mounted into the container.
	ConfigPath = "/etc/ssh/sshd_config"
	// DropinName sorts first so it wins over other drop-ins (sshd keeps the
	// first value it sees).
	DropinName = "00-lumgr.conf"

	beginMarker = "# BEGIN lumgr: SSH login methods (managed by lumgr, edits are overwritten)"
	endMarker   = "# END lumgr: SSH login methods"

	cmdTimeout = 15 * time.Second
)

// AuthOptions selects which SSH login methods sshd accepts.
type AuthOptions struct {
	Pubkey   bool
	Password bool
}

var includeRe = regexp.MustCompile(`(?im)^\s*Include\s+(.+)$`)

// Apply writes the login methods to the host sshd config and reloads sshd.
func Apply(opt AuthOptions) error {
	changed, err := WriteConfig(ConfigPath, opt)
	if err != nil {
		return err
	}
	if !changed {
		return nil
	}
	return Reload(hostProc())
}

// WriteConfig updates the sshd config at path. Drop-ins are used when the
// config includes sshd_config.d, otherwise the main file is edited directly.
// It reports whether any file content changed.
func WriteConfig(path string, opt AuthOptions) (bool, error) {
	main, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return false, fmt.Errorf("%s not found: mount the host /etc/ssh into the container", path)
		}
		return false, err
	}

	target, content := path, string(main)
	if dir, ok := dropinDir(path, content); ok {
		target = filepath.Join(dir, DropinName)
		content = readFileOrEmpty(target)
	}

	next := setBlock(content, opt)
	if next == content {
		return false, nil
	}

	perm := os.FileMode(0644)
	if st, err := os.Stat(target); err == nil {
		perm = st.Mode().Perm()
	}
	if err := hostfs.WriteFileAtomic(target, []byte(next), perm); err != nil {
		return false, err
	}
	logger.Info("Updated SSH login methods in %s (pubkey=%v, password=%v)", target, opt.Pubkey, opt.Password)
	return true, nil
}

// dropinDir returns the sshd_config.d directory referenced by an Include line.
func dropinDir(configPath, content string) (string, bool) {
	for _, m := range includeRe.FindAllStringSubmatch(content, -1) {
		for _, arg := range strings.Fields(m[1]) {
			if !strings.Contains(arg, "sshd_config.d") {
				continue
			}
			if !filepath.IsAbs(arg) {
				// sshd resolves relative Include paths against /etc/ssh.
				arg = filepath.Join(filepath.Dir(configPath), arg)
			}
			if ok, _ := filepath.Match(filepath.Base(arg), DropinName); !ok {
				continue
			}
			dir := filepath.Dir(arg)
			if st, err := os.Stat(dir); err == nil && st.IsDir() {
				return dir, true
			}
		}
	}
	return "", false
}

// setBlock returns content with the managed block replaced, or prepended at
// the top of the file (sshd keeps the first value, so nothing below wins).
func setBlock(content string, opt AuthOptions) string {
	lines := strings.Split(content, "\n")
	block := []string{
		beginMarker,
		"PubkeyAuthentication " + yesNo(opt.Pubkey),
		"PasswordAuthentication " + yesNo(opt.Password),
		endMarker,
	}

	for i := 0; i < len(lines); i++ {
		if strings.TrimSpace(lines[i]) != beginMarker {
			continue
		}
		end := i + 1
		for end < len(lines) && strings.TrimSpace(lines[end]) != endMarker {
			end++
		}
		if end == len(lines) {
			break
		}
		out := append([]string{}, lines[:i]...)
		out = append(out, block...)
		out = append(out, lines[end+1:]...)
		return strings.Join(out, "\n")
	}

	return strings.Join(append(block, lines...), "\n")
}

func yesNo(b bool) string {
	if b {
		return "yes"
	}
	return "no"
}

func readFileOrEmpty(path string) string {
	b, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	return string(b)
}

func hostProc() string {
	if st, err := os.Stat("/host/proc"); err == nil && st.IsDir() {
		return "/host/proc"
	}
	return "/proc"
}

// Reload makes sshd re-read its config. It prefers the host systemd unit and
// falls back to SIGHUP on the listening sshd process.
func Reload(procRoot string) error {
	for _, unit := range []string{"ssh", "sshd"} {
		err := hostCmd("-m", "-n", "--", "systemctl", "reload-or-restart", unit)
		if err == nil {
			logger.Info("Reloaded host sshd via systemctl %s", unit)
			return nil
		}
		logger.Info("systemctl reload %s failed: %v", unit, err)
	}

	pid, err := listenerPID(procRoot)
	if err != nil {
		return fmt.Errorf("failed to reload sshd: %w", err)
	}
	if err := hostCmd("-m", "-p", "--", "kill", "-HUP", strconv.Itoa(pid)); err != nil {
		return fmt.Errorf("failed to reload sshd (pid %d): %w", pid, err)
	}
	logger.Info("Reloaded host sshd (pid %d) via SIGHUP", pid)
	return nil
}

// hostCmd runs a command in the host namespaces (requires --pid=host).
func hostCmd(args ...string) error {
	ctx, cancel := context.WithTimeout(context.Background(), cmdTimeout)
	defer cancel()
	out, err := exec.CommandContext(ctx, "nsenter", append([]string{"-t", "1"}, args...)...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("%v: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

// listenerPID finds the sshd daemon process: the one whose parent is PID 1,
// or else the lowest-numbered sshd process.
func listenerPID(procRoot string) (int, error) {
	ents, err := os.ReadDir(procRoot)
	if err != nil {
		return 0, err
	}
	best, bestOK := 0, false
	for _, e := range ents {
		pid, err := strconv.Atoi(e.Name())
		if err != nil || pid == 1 {
			continue
		}
		comm, err := os.ReadFile(filepath.Join(procRoot, e.Name(), "comm"))
		if err != nil || strings.TrimSpace(string(comm)) != "sshd" {
			continue
		}
		if ppid := ppidOf(filepath.Join(procRoot, e.Name(), "stat")); ppid == 1 {
			return pid, nil
		}
		if !bestOK || pid < best {
			best, bestOK = pid, true
		}
	}
	if !bestOK {
		return 0, fmt.Errorf("no running sshd process found in %s", procRoot)
	}
	return best, nil
}

// ppidOf reads the parent PID from a /proc/<pid>/stat file.
func ppidOf(statPath string) int {
	b, err := os.ReadFile(statPath)
	if err != nil {
		return 0
	}
	// The comm field is wrapped in parens and may contain spaces.
	i := bytes.LastIndexByte(b, ')')
	if i < 0 || i+2 >= len(b) {
		return 0
	}
	fields := strings.Fields(string(b[i+2:]))
	if len(fields) < 2 {
		return 0
	}
	ppid, _ := strconv.Atoi(fields[1])
	return ppid
}
