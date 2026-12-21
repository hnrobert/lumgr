package server

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"

	"github.com/hnrobert/lumgr/internal/auth"
	"github.com/hnrobert/lumgr/internal/logger"
	"github.com/hnrobert/lumgr/internal/passkey"
)

const (
	// pkSessionTTL bounds how long a browser may take to answer a ceremony.
	pkSessionTTL = 5 * time.Minute
	// pkMaxBody bounds the assertion/attestation payloads.
	pkMaxBody = 1 << 20
	// pkMaxName bounds the label given to a passkey.
	pkMaxName = 40
)

// pkSession is a pending WebAuthn ceremony. username is empty when the
// ceremony must not succeed (unknown user, no passkeys).
type pkSession struct {
	username string
	// name is the label for a credential being registered.
	name string
	data webauthn.SessionData
	// expires is the server-side deadline. The library's SessionData.Expires
	// is only the browser dialog timeout and may be zero.
	expires time.Time
}

type pkSessionCache struct {
	mu sync.Mutex
	m  map[string]pkSession
}

func (c *pkSessionCache) put(s pkSession) string {
	id := make([]byte, 32)
	_, _ = rand.Read(id)
	key := hex.EncodeToString(id)
	s.expires = time.Now().Add(pkSessionTTL)

	c.mu.Lock()
	defer c.mu.Unlock()
	if c.m == nil {
		c.m = map[string]pkSession{}
	}
	// Drop expired entries so the map cannot grow without bound.
	for k, v := range c.m {
		if time.Now().After(v.expires) {
			delete(c.m, k)
		}
	}
	c.m[key] = s
	return key
}

// take removes and returns the session, so each ceremony can be finished once.
func (c *pkSessionCache) take(key string) (pkSession, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	s, ok := c.m[key]
	if ok {
		delete(c.m, key)
	}
	if !ok || time.Now().After(s.expires) {
		return pkSession{}, false
	}
	return s, true
}

func (a *App) pkCookieName() string {
	return a.cookieName + "_pk"
}

func (a *App) setPKCookie(w http.ResponseWriter, r *http.Request, value string) {
	http.SetCookie(w, &http.Cookie{
		Name:     a.pkCookieName(),
		Value:    value,
		Path:     "/",
		MaxAge:   int(pkSessionTTL / time.Second),
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Secure:   requestScheme(r) == "https",
	})
}

func (a *App) clearPKCookie(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{Name: a.pkCookieName(), Value: "", Path: "/", MaxAge: -1, HttpOnly: true})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func pkError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

// requestScheme honors the proxy header lumgr is usually served behind.
func requestScheme(r *http.Request) string {
	if r.TLS != nil {
		return "https"
	}
	if p := strings.TrimSpace(strings.Split(r.Header.Get("X-Forwarded-Proto"), ",")[0]); p != "" {
		return p
	}
	return "http"
}

// hostWithoutPort strips the port from a Host header value.
func hostWithoutPort(host string) string {
	if h, _, err := net.SplitHostPort(host); err == nil {
		return h
	}
	return strings.Trim(host, "[]")
}

// webauthnFor builds the Relying Party for the host the browser used, unless
// LUMGR_RP_ID pins it. It returns the instance and the RP ID.
func (a *App) webauthnFor(r *http.Request) (*webauthn.WebAuthn, string, error) {
	host := hostWithoutPort(r.Host)
	rpID := strings.TrimSpace(os.Getenv("LUMGR_RP_ID"))
	if rpID == "" {
		rpID = host
	}
	if rpID == "" {
		return nil, "", errors.New("passkeys need a hostname; set LUMGR_RP_ID")
	}
	// Accept both schemes of the same host: a proxy that does not forward
	// X-Forwarded-Proto would otherwise break the ceremony.
	w, err := webauthn.New(&webauthn.Config{
		RPID:          rpID,
		RPDisplayName: "lumgr",
		RPOrigins:     []string{"https://" + host, "http://" + host},
	})
	if err != nil {
		return nil, "", errors.New("passkeys are not available for this address (use a hostname, not an IP, or set LUMGR_RP_ID)")
	}
	return w, rpID, nil
}

func pkDecode(w http.ResponseWriter, r *http.Request, v any) bool {
	r.Body = http.MaxBytesReader(w, r.Body, pkMaxBody)
	dec := json.NewDecoder(r.Body)
	if err := dec.Decode(v); err != nil {
		pkError(w, http.StatusBadRequest, "Invalid request.")
		return false
	}
	return true
}

// handleLoginPasskeyBegin starts a login ceremony for a username. Unknown
// users and users without passkeys get a real challenge too, so the response
// does not reveal whether an account has passkeys.
func (a *App) handleLoginPasskeyBegin(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	if usernameFrom(r) != "" {
		writeJSON(w, http.StatusOK, map[string]string{"ok": "true", "redirect": "/"})
		return
	}
	var req struct {
		Username string `json:"username"`
	}
	if !pkDecode(w, r, &req) {
		return
	}
	username := strings.TrimSpace(req.Username)

	wa, _, err := a.webauthnFor(r)
	if err != nil {
		pkError(w, http.StatusBadRequest, err.Error())
		return
	}

	profile, err := a.passkeys.Load(username)
	loginable := err == nil && profile.HasCredentials()
	if !loginable {
		username = ""
		// A throwaway user yields well-formed options for the authenticator.
		id, _ := passkey.NewID()
		dummy, _ := passkey.NewID()
		profile = passkey.Profile{ID: id, Credentials: []passkey.Credential{{ID: dummy}}}
	}

	opts, sess, err := wa.BeginLogin(profile, webauthn.WithUserVerification(protocol.VerificationRequired))
	if err != nil {
		logger.Error("Passkey login begin failed: %v", err)
		pkError(w, http.StatusInternalServerError, "Could not start passkey login.")
		return
	}

	a.setPKCookie(w, r, a.pkSessions.put(pkSession{username: username, data: *sess}))
	writeJSON(w, http.StatusOK, map[string]any{"publicKey": opts.Response})
}

// handleLoginPasskeyFinish verifies the assertion and signs the user in.
func (a *App) handleLoginPasskeyFinish(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	c, err := r.Cookie(a.pkCookieName())
	if err != nil {
		pkError(w, http.StatusBadRequest, "Passkey login expired. Try again.")
		return
	}
	sess, ok := a.pkSessions.take(c.Value)
	a.clearPKCookie(w)
	if !ok || sess.username == "" {
		logger.Info("Rejected passkey login from %s: no usable session", remoteIP(r))
		pkError(w, http.StatusForbidden, "Passkey login failed.")
		return
	}

	profile, err := a.passkeys.Load(sess.username)
	if err != nil || !profile.HasCredentials() {
		pkError(w, http.StatusForbidden, "Passkey login failed.")
		return
	}
	wa, _, err := a.webauthnFor(r)
	if err != nil {
		pkError(w, http.StatusBadRequest, err.Error())
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, pkMaxBody)
	cred, err := wa.FinishLogin(profile, sess.data, r)
	if err != nil {
		logger.Info("Failed passkey login for user %s from %s: %v", sess.username, remoteIP(r), err)
		pkError(w, http.StatusForbidden, "Passkey login failed.")
		return
	}

	if profile.Track(passkey.FromWebAuthn(cred, "", "", time.Now().UTC()), time.Now().UTC()) {
		if err := a.passkeys.Save(sess.username, profile); err != nil {
			logger.Warn("Failed to update passkey usage for %s: %v", sess.username, err)
		}
	}

	admin, _ := auth.IsAdmin(sess.username)
	tok, err := auth.SignHS256(a.secret, sess.username, admin, 24*time.Hour)
	if err != nil {
		pkError(w, http.StatusInternalServerError, "Failed to create session.")
		return
	}
	logger.Info("User %s logged in with a passkey from %s", sess.username, remoteIP(r))
	a.issueCookie(w, tok)
	writeJSON(w, http.StatusOK, map[string]string{"ok": "true", "redirect": "/"})
}

// handleSettingsPasskeyBegin starts registering a passkey for the current user.
func (a *App) handleSettingsPasskeyBegin(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		Name string `json:"name"`
	}
	if !pkDecode(w, r, &req) {
		return
	}
	name := strings.TrimSpace(req.Name)
	if name == "" {
		name = "Passkey"
	}
	if utf8.RuneCountInString(name) > pkMaxName {
		name = string([]rune(name)[:pkMaxName])
	}

	user := usernameFrom(r)
	profile, err := a.passkeys.Load(user)
	if err != nil {
		pkError(w, http.StatusInternalServerError, "Could not load your passkeys.")
		return
	}
	// The user handle must exist before the first credential is saved.
	if len(profile.ID) == 0 {
		if profile.ID, err = passkey.NewID(); err != nil {
			pkError(w, http.StatusInternalServerError, "Could not start passkey registration.")
			return
		}
	}

	wa, _, err := a.webauthnFor(r)
	if err != nil {
		pkError(w, http.StatusBadRequest, err.Error())
		return
	}
	opts, sess, err := wa.BeginRegistration(profile,
		webauthn.WithAuthenticatorSelection(protocol.AuthenticatorSelection{
			UserVerification: protocol.VerificationRequired,
			ResidentKey:      protocol.ResidentKeyRequirementPreferred,
		}),
		webauthn.WithConveyancePreference(protocol.PreferNoAttestation),
	)
	if err != nil {
		logger.Error("Passkey registration begin failed for %s: %v", user, err)
		pkError(w, http.StatusInternalServerError, "Could not start passkey registration.")
		return
	}

	a.setPKCookie(w, r, a.pkSessions.put(pkSession{username: user, name: name, data: *sess}))
	writeJSON(w, http.StatusOK, map[string]any{"publicKey": opts.Response})
}

// handleSettingsPasskeyFinish verifies a new credential and stores it.
func (a *App) handleSettingsPasskeyFinish(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	user := usernameFrom(r)
	c, err := r.Cookie(a.pkCookieName())
	if err != nil {
		pkError(w, http.StatusBadRequest, "Passkey registration expired. Try again.")
		return
	}
	sess, ok := a.pkSessions.take(c.Value)
	a.clearPKCookie(w)
	if !ok || sess.username != user {
		pkError(w, http.StatusForbidden, "Passkey registration failed. Try again.")
		return
	}

	profile, err := a.passkeys.Load(user)
	if err != nil {
		pkError(w, http.StatusInternalServerError, "Could not load your passkeys.")
		return
	}
	if len(profile.ID) == 0 {
		profile.ID = sess.data.UserID
	}
	wa, rpID, err := a.webauthnFor(r)
	if err != nil {
		pkError(w, http.StatusBadRequest, err.Error())
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, pkMaxBody)
	cred, err := wa.FinishRegistration(profile, sess.data, r)
	if err != nil {
		logger.Info("Failed passkey registration for %s from %s: %v", user, remoteIP(r), err)
		pkError(w, http.StatusBadRequest, "Passkey registration failed. Try again.")
		return
	}

	if err := profile.Add(passkey.FromWebAuthn(cred, sess.name, rpID, time.Now().UTC())); err != nil {
		pkError(w, http.StatusConflict, err.Error())
		return
	}
	if err := a.passkeys.Save(user, profile); err != nil {
		logger.Error("Failed to save passkey for %s: %v", user, err)
		pkError(w, http.StatusInternalServerError, "Could not save the passkey.")
		return
	}
	logger.Info("User %s registered a passkey (%s) from %s", user, sess.name, remoteIP(r))
	writeJSON(w, http.StatusOK, map[string]string{"ok": "true"})
}

// handleSettingsPasskeyDelete removes one of the current user's passkeys.
func (a *App) handleSettingsPasskeyDelete(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	_ = r.ParseForm()
	user := usernameFrom(r)
	to := "/settings/security?"

	profile, err := a.passkeys.Load(user)
	id, decErr := base64.RawURLEncoding.DecodeString(r.Form.Get("id"))
	if err != nil || decErr != nil {
		http.Redirect(w, r, to+"pkerr=invalid", http.StatusSeeOther)
		return
	}
	if err := profile.Remove(id); err != nil {
		http.Redirect(w, r, to+"pkerr=last", http.StatusSeeOther)
		return
	}
	if err := a.passkeys.Save(user, profile); err != nil {
		logger.Error("Failed to delete passkey for %s: %v", user, err)
		http.Redirect(w, r, to+"pkerr=1", http.StatusSeeOther)
		return
	}
	logger.Info("User %s deleted a passkey from %s", user, remoteIP(r))
	http.Redirect(w, r, to+"pkok=del", http.StatusSeeOther)
}

// handleSettingsPasswordLogin sets whether the current user may sign in with
// a password.
func (a *App) handleSettingsPasswordLogin(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	_ = r.ParseForm()
	user := usernameFrom(r)
	to := "/settings/security?"

	profile, err := a.passkeys.Load(user)
	if err != nil {
		http.Redirect(w, r, to+"pkerr=1", http.StatusSeeOther)
		return
	}
	if err := profile.SetPasswordDisabled(r.Form.Get("allow") != "1"); err != nil {
		http.Redirect(w, r, to+"pkerr=nopasskey", http.StatusSeeOther)
		return
	}
	if err := a.passkeys.Save(user, profile); err != nil {
		logger.Error("Failed to save login methods for %s: %v", user, err)
		http.Redirect(w, r, to+"pkerr=1", http.StatusSeeOther)
		return
	}
	logger.Info("User %s set password login to %v from %s", user, profile.AllowPassword(), remoteIP(r))
	http.Redirect(w, r, to+"pkok=pw", http.StatusSeeOther)
}

// handleAdminUserPasswordLogin lets an admin restore password login for a
// locked-out user, or disable it the same way the user could.
func (a *App) handleAdminUserPasswordLogin(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	_ = r.ParseForm()
	username := strings.TrimSpace(r.Form.Get("username"))
	back := "/admin/users/edit?user=" + username + "&"

	profile, err := a.passkeys.Load(username)
	if err != nil {
		http.Redirect(w, r, back+"flash="+url.QueryEscape("Invalid account name: "+username), http.StatusSeeOther)
		return
	}
	if r.Form.Get("allow") == "1" {
		profile.PasswordDisabled = false
	} else if err := profile.SetPasswordDisabled(true); err != nil {
		http.Redirect(w, r, back+"flash="+url.QueryEscape(err.Error()), http.StatusSeeOther)
		return
	}
	if err := a.passkeys.Save(username, profile); err != nil {
		logger.Error("Failed to save login methods for %s: %v", username, err)
		http.Redirect(w, r, back+"err=1", http.StatusSeeOther)
		return
	}
	logger.Info("Admin %s set password login for %s to %v", usernameFrom(r), username, profile.AllowPassword())
	http.Redirect(w, r, back+"ok=1", http.StatusSeeOther)
}
