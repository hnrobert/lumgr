package server

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"crypto/tls"

	"github.com/fxamacker/cbor/v2"

	"github.com/hnrobert/lumgr/internal/auth"
	"github.com/hnrobert/lumgr/internal/config"
	"github.com/hnrobert/lumgr/internal/invite"
	"github.com/hnrobert/lumgr/internal/passkey"
	"github.com/hnrobert/lumgr/internal/usercmd"
)

const (
	testRPID   = "lumgr.test"
	testOrigin = "https://" + testRPID
	testSecret = "0123456789abcdef0123456789abcdef"
)

// fakeAuthenticator produces signed WebAuthn registrations and assertions.
type fakeAuthenticator struct {
	priv      *ecdsa.PrivateKey
	id        []byte
	signCount uint32
}

func newFakeAuthenticator(t *testing.T) *fakeAuthenticator {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	id := make([]byte, 32)
	if _, err := rand.Read(id); err != nil {
		t.Fatal(err)
	}
	return &fakeAuthenticator{priv: priv, id: id}
}

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func leftPad(b []byte, n int) []byte {
	if len(b) >= n {
		return b
	}
	return append(make([]byte, n-len(b)), b...)
}

// coseKey encodes the public key as a COSE EC2 P-256 map.
func (f *fakeAuthenticator) coseKey() []byte {
	pub := &f.priv.PublicKey
	b, err := cbor.Marshal(map[int]interface{}{
		1: 2, 3: -7, -1: 1,
		-2: leftPad(pub.X.Bytes(), 32),
		-3: leftPad(pub.Y.Bytes(), 32),
	})
	if err != nil {
		panic(err)
	}
	return b
}

func (f *fakeAuthenticator) clientData(kind string, challenge []byte, origin string) []byte {
	b, _ := json.Marshal(map[string]interface{}{
		"type": kind, "challenge": b64(challenge), "origin": origin, "crossOrigin": false,
	})
	return b
}

// attestation builds a "none"-format attestation object.
func (f *fakeAuthenticator) attestation(challenge []byte, origin string) (attObj, clientDataJSON []byte) {
	rpHash := sha256.Sum256([]byte(testRPID))
	authData := rpHash[:]
	authData = append(authData, 0x45, 0, 0, 0, 0) // UP | UV | AT, signCount 0
	authData = append(authData, make([]byte, 16)...)
	authData = binary.BigEndian.AppendUint16(authData, uint16(len(f.id)))
	authData = append(authData, f.id...)
	authData = append(authData, f.coseKey()...)

	attObj, _ = cbor.Marshal(map[string]interface{}{"fmt": "none", "attStmt": map[string]interface{}{}, "authData": authData})
	clientDataJSON = f.clientData("webauthn.create", challenge, origin)
	return attObj, clientDataJSON
}

// assertion signs an assertion for the given challenge.
func (f *fakeAuthenticator) assertion(challenge []byte, origin string, userHandle []byte) map[string]interface{} {
	rpHash := sha256.Sum256([]byte(testRPID))
	authData := rpHash[:]
	authData = append(authData, 0x05, 0, 0, 0, 0) // UP | UV
	f.signCount++
	binary.BigEndian.PutUint32(authData[len(authData)-4:], f.signCount)

	clientDataJSON := f.clientData("webauthn.get", challenge, origin)
	clientHash := sha256.Sum256(clientDataJSON)
	payloadHash := sha256.Sum256(append(append([]byte{}, authData...), clientHash[:]...))
	sig, err := ecdsa.SignASN1(rand.Reader, f.priv, payloadHash[:])
	if err != nil {
		panic(err)
	}
	return map[string]interface{}{
		"id": b64(f.id), "rawId": b64(f.id), "type": "public-key",
		"response": map[string]interface{}{
			"clientDataJSON":    b64(clientDataJSON),
			"authenticatorData": b64(authData),
			"signature":         b64(sig),
			"userHandle":        b64(userHandle),
		},
	}
}

func newPasskeyTestApp(t *testing.T) (*App, http.Handler) {
	t.Helper()
	pages, err := parsePages()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	cfg := config.NewStore(filepath.Join(dir, "config.json"))
	if err := cfg.Ensure(); err != nil {
		t.Fatal(err)
	}
	a := &App{
		secret:     []byte(testSecret),
		cookieName: "lumgr_token",
		pages:      pages,
		users:      usercmd.New(),
		invites:    invite.NewStore(filepath.Join(dir, "invites.json")),
		cfg:        cfg,
		passkeys:   passkey.NewStore(filepath.Join(dir, "passkeys")),
	}
	return a, a.routes()
}

func sessionCookie(t *testing.T, a *App, username string, admin bool) *http.Cookie {
	t.Helper()
	tok, err := auth.SignHS256(a.secret, username, admin, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	return &http.Cookie{Name: a.cookieName, Value: tok}
}

func postJSON(h http.Handler, cookies []*http.Cookie, target string, body any) *httptest.ResponseRecorder {
	b, _ := json.Marshal(body)
	req := httptest.NewRequest("POST", testOrigin+target, strings.NewReader(string(b)))
	req.Header.Set("Content-Type", "application/json")
	for _, c := range cookies {
		if c != nil {
			req.AddCookie(c)
		}
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func postForm(h http.Handler, cookies []*http.Cookie, target string, form url.Values) *httptest.ResponseRecorder {
	req := httptest.NewRequest("POST", testOrigin+target, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	for _, c := range cookies {
		req.AddCookie(c)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func get(h http.Handler, cookies []*http.Cookie, target string) *httptest.ResponseRecorder {
	req := httptest.NewRequest("GET", testOrigin+target, nil)
	for _, c := range cookies {
		req.AddCookie(c)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func optionsChallenge(t *testing.T, rec *httptest.ResponseRecorder) (challenge []byte, pkCookie *http.Cookie) {
	t.Helper()
	if rec.Code != http.StatusOK {
		t.Fatalf("begin: HTTP %d: %s", rec.Code, rec.Body.String())
	}
	var resp struct {
		PublicKey struct {
			Challenge string `json:"challenge"`
		} `json:"publicKey"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	challenge, err := base64.RawURLEncoding.DecodeString(resp.PublicKey.Challenge)
	if err != nil || len(challenge) == 0 {
		t.Fatalf("bad challenge: %v", err)
	}
	for _, c := range rec.Result().Cookies() {
		if strings.HasSuffix(c.Name, "_pk") {
			pkCookie = c
		}
	}
	if pkCookie == nil {
		t.Fatal("begin did not set the ceremony cookie")
	}
	return challenge, pkCookie
}

func TestPasskeyRegistrationAndLogin(t *testing.T) {
	a, h := newPasskeyTestApp(t)
	alice := sessionCookie(t, a, "alice", false)
	authn := newFakeAuthenticator(t)

	// Guards: password login cannot be disabled without a passkey.
	rec := postForm(h, []*http.Cookie{alice}, "/settings/security/password_login", url.Values{"allow": {"0"}})
	if rec.Code != http.StatusSeeOther || !strings.HasSuffix(rec.Header().Get("Location"), "pkerr=nopasskey") {
		t.Fatalf("disabling password without passkey: %d %s", rec.Code, rec.Header().Get("Location"))
	}
	if p, _ := a.passkeys.Load("alice"); !p.AllowPassword() {
		t.Fatal("password login should still be allowed")
	}

	// Register a passkey.
	rec = postJSON(h, []*http.Cookie{alice}, "/settings/passkeys/begin", map[string]string{"name": "test key"})
	challenge, pk := optionsChallenge(t, rec)
	attObj, clientData := authn.attestation(challenge, testOrigin)
	finish := map[string]interface{}{
		"id": b64(authn.id), "rawId": b64(authn.id), "type": "public-key",
		"response": map[string]interface{}{
			"attestationObject": b64(attObj), "clientDataJSON": b64(clientData), "transports": []string{"usb"},
		},
	}
	rec = postJSON(h, []*http.Cookie{alice, pk}, "/settings/passkeys/finish", finish)
	if rec.Code != http.StatusOK {
		t.Fatalf("finish registration: HTTP %d: %s", rec.Code, rec.Body.String())
	}
	profile, err := a.passkeys.Load("alice")
	if err != nil || len(profile.Credentials) != 1 {
		t.Fatalf("credential not stored: %+v err=%v", profile, err)
	}
	if c := profile.Credentials[0]; c.Name != "test key" || !c.UserVerified || c.RPID != testRPID || len(profile.ID) == 0 {
		t.Fatalf("unexpected credential: %+v", c)
	}

	// The ceremony is single-use: replaying it fails and adds nothing.
	rec = postJSON(h, []*http.Cookie{alice, pk}, "/settings/passkeys/finish", finish)
	if rec.Code == http.StatusOK {
		t.Fatal("replayed registration should fail")
	}
	if p, _ := a.passkeys.Load("alice"); len(p.Credentials) != 1 {
		t.Fatal("replay stored a credential")
	}

	// The page lists the passkey.
	if body := get(h, []*http.Cookie{alice}, "/settings/security").Body.String(); !strings.Contains(body, "test key") {
		t.Fatal("security page does not list the passkey")
	}

	// Now password login can be disabled, and the last passkey is pinned.
	rec = postForm(h, []*http.Cookie{alice}, "/settings/security/password_login", url.Values{"allow": {"0"}})
	if !strings.HasSuffix(rec.Header().Get("Location"), "pkok=pw") {
		t.Fatalf("disabling password: %s", rec.Header().Get("Location"))
	}
	if p, _ := a.passkeys.Load("alice"); p.AllowPassword() {
		t.Fatal("password login should be disabled")
	}
	rec = postForm(h, []*http.Cookie{alice}, "/settings/passkeys/delete", url.Values{"id": {b64(authn.id)}})
	if !strings.HasSuffix(rec.Header().Get("Location"), "pkerr=last") {
		t.Fatalf("removing last passkey: %s", rec.Header().Get("Location"))
	}
	if p, _ := a.passkeys.Load("alice"); len(p.Credentials) != 1 {
		t.Fatal("last passkey was removed")
	}

	// Password login is refused with the generic error.
	rec = postForm(h, nil, "/login", url.Values{"username": {"alice"}, "password": {"anything"}})
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "Invalid username or password.") {
		t.Fatalf("password login with password disabled: %d", rec.Code)
	}

	// Passkey login succeeds and issues a session, without a username: the
	// authenticator names the account through its user handle.
	rec = postJSON(h, nil, "/login/passkey/begin", nil)
	challenge, pk = optionsChallenge(t, rec)
	rec = postJSON(h, []*http.Cookie{pk}, "/login/passkey/finish", authn.assertion(challenge, testOrigin, profile.ID))
	if rec.Code != http.StatusOK {
		t.Fatalf("finish login: HTTP %d: %s", rec.Code, rec.Body.String())
	}
	var session *http.Cookie
	for _, c := range rec.Result().Cookies() {
		if c.Name == a.cookieName {
			session = c
		}
	}
	if session == nil {
		t.Fatal("passkey login did not issue a session cookie")
	}
	if claims, err := auth.ParseHS256(a.secret, session.Value); err != nil || claims.Username != "alice" {
		t.Fatalf("session claims: %+v err=%v", claims, err)
	}
	if p, _ := a.passkeys.Load("alice"); p.Credentials[0].SignCount != 1 || p.Credentials[0].LastUsedAt.IsZero() {
		t.Fatalf("credential usage not tracked: %+v", p.Credentials[0])
	}
}

func TestPasskeyLoginRejections(t *testing.T) {
	a, h := newPasskeyTestApp(t)
	alice := sessionCookie(t, a, "alice", false)
	authn := registerPasskey(t, h, alice)
	profile, _ := a.passkeys.Load("alice")

	// begin starts a login ceremony and returns its challenge and cookie.
	begin := func() ([]byte, *http.Cookie) {
		rec := postJSON(h, nil, "/login/passkey/begin", nil)
		if strings.Contains(rec.Body.String(), "allowCredentials") {
			t.Fatalf("usernameless login must not name credentials: %s", rec.Body.String())
		}
		return optionsChallenge(t, rec)
	}
	// finish completes a ceremony and returns the status and whether a session was issued.
	finish := func(pk *http.Cookie, assertion map[string]interface{}) (int, bool) {
		rec := postJSON(h, []*http.Cookie{pk}, "/login/passkey/finish", assertion)
		issued := false
		for _, c := range rec.Result().Cookies() {
			if c.Name == a.cookieName && c.MaxAge > 0 {
				issued = true
			}
		}
		return rec.Code, issued
	}
	expectRejected := func(name string, code int, issued bool) {
		t.Helper()
		// 400 = no ceremony to finish, 403 = ceremony refused.
		if (code != http.StatusForbidden && code != http.StatusBadRequest) || issued {
			t.Fatalf("case %q: HTTP %d issued=%v, want a rejection without session", name, code, issued)
		}
	}
	signed := func(challenge []byte) map[string]interface{} {
		return authn.assertion(challenge, testOrigin, profile.ID)
	}
	tampered := func(challenge []byte) map[string]interface{} {
		bad := signed(challenge)
		sig, _ := base64.RawURLEncoding.DecodeString(bad["response"].(map[string]interface{})["signature"].(string))
		sig[len(sig)-1] ^= 0x01
		bad["response"].(map[string]interface{})["signature"] = b64(sig)
		return bad
	}
	unknownHandle := func(challenge []byte) map[string]interface{} {
		other, _ := passkey.NewID()
		return authn.assertion(challenge, testOrigin, other)
	}
	noHandle := func(challenge []byte) map[string]interface{} {
		bad := signed(challenge)
		bad["response"].(map[string]interface{})["userHandle"] = nil
		return bad
	}
	wrongOrigin := func(challenge []byte) map[string]interface{} {
		return authn.assertion(challenge, "https://evil.example", profile.ID)
	}

	// Valid assertion as a baseline.
	challenge, pk := begin()
	if code, _ := finish(pk, signed(challenge)); code != http.StatusOK {
		t.Fatalf("baseline login: HTTP %d", code)
	}

	cases := []struct {
		name   string
		cookie bool
		make   func(challenge []byte) map[string]interface{}
	}{
		{"wrong origin", true, wrongOrigin},
		{"no ceremony cookie", false, signed},
		{"unknown user handle", true, unknownHandle},
		{"missing user handle", true, noHandle},
		{"tampered signature", true, tampered},
	}
	for _, c := range cases {
		challenge, pk := begin()
		if !c.cookie {
			pk = nil
		}
		code, issued := finish(pk, c.make(challenge))
		expectRejected(c.name, code, issued)
	}

	// A registration ceremony cannot be finished as a login.
	rec := postJSON(h, []*http.Cookie{alice}, "/settings/passkeys/begin", map[string]string{"name": "key"})
	challenge, pk = optionsChallenge(t, rec)
	code, issued := finish(pk, signed(challenge))
	expectRejected("registration ceremony", code, issued)

	// Ceremony cookies are single-use.
	challenge, pk = begin()
	if code, _ := finish(pk, signed(challenge)); code != http.StatusOK {
		t.Fatalf("first use: HTTP %d", code)
	}
	code, issued = finish(pk, signed(challenge))
	expectRejected("replay", code, issued)

	// An account that disabled password login still signs in with its passkey.
	rec = postForm(h, []*http.Cookie{alice}, "/settings/security/password_login", url.Values{"allow": {"0"}})
	if !strings.HasSuffix(rec.Header().Get("Location"), "pkok=pw") {
		t.Fatalf("disabling password: %s", rec.Header().Get("Location"))
	}
	challenge, pk = begin()
	if code, issued := finish(pk, signed(challenge)); code != http.StatusOK || !issued {
		t.Fatalf("passkey login with password disabled: HTTP %d issued=%v", code, issued)
	}
}

// registerPasskey registers a passkey for the session's user and returns
// the authenticator that holds it.
func registerPasskey(t *testing.T, h http.Handler, session *http.Cookie) *fakeAuthenticator {
	t.Helper()
	authn := newFakeAuthenticator(t)
	rec := postJSON(h, []*http.Cookie{session}, "/settings/passkeys/begin", map[string]string{"name": "key"})
	challenge, pk := optionsChallenge(t, rec)
	attObj, clientData := authn.attestation(challenge, testOrigin)
	rec = postJSON(h, []*http.Cookie{session, pk}, "/settings/passkeys/finish", map[string]interface{}{
		"id": b64(authn.id), "rawId": b64(authn.id), "type": "public-key",
		"response": map[string]interface{}{
			"attestationObject": b64(attObj), "clientDataJSON": b64(clientData),
		},
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("register: HTTP %d: %s", rec.Code, rec.Body.String())
	}
	return authn
}

func TestPasskeyRegistrationRequiresMatchingSession(t *testing.T) {
	a, h := newPasskeyTestApp(t)
	alice := sessionCookie(t, a, "alice", false)
	bob := sessionCookie(t, a, "bob", false)
	authn := newFakeAuthenticator(t)

	// A ceremony started by alice cannot be finished by bob.
	rec := postJSON(h, []*http.Cookie{alice}, "/settings/passkeys/begin", map[string]string{"name": "key"})
	challenge, pk := optionsChallenge(t, rec)
	attObj, clientData := authn.attestation(challenge, testOrigin)
	rec = postJSON(h, []*http.Cookie{bob, pk}, "/settings/passkeys/finish", map[string]interface{}{
		"id": b64(authn.id), "rawId": b64(authn.id), "type": "public-key",
		"response": map[string]interface{}{"attestationObject": b64(attObj), "clientDataJSON": b64(clientData)},
	})
	if rec.Code != http.StatusForbidden {
		t.Fatalf("cross-user registration: HTTP %d", rec.Code)
	}
	for _, u := range []string{"alice", "bob"} {
		if p, _ := a.passkeys.Load(u); p.HasCredentials() {
			t.Fatalf("%s gained a credential", u)
		}
	}

	// Registration without a session is refused.
	rec = postJSON(h, nil, "/settings/passkeys/begin", map[string]string{"name": "key"})
	if rec.Code != http.StatusSeeOther && rec.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated begin: HTTP %d", rec.Code)
	}

	// A registration from a foreign origin is refused.
	rec = postJSON(h, []*http.Cookie{alice}, "/settings/passkeys/begin", map[string]string{"name": "key"})
	challenge, pk = optionsChallenge(t, rec)
	attObj, clientData = authn.attestation(challenge, "https://evil.example")
	rec = postJSON(h, []*http.Cookie{alice, pk}, "/settings/passkeys/finish", map[string]interface{}{
		"id": b64(authn.id), "rawId": b64(authn.id), "type": "public-key",
		"response": map[string]interface{}{"attestationObject": b64(attObj), "clientDataJSON": b64(clientData)},
	})
	if rec.Code == http.StatusOK {
		t.Fatal("foreign-origin registration accepted")
	}
}

func TestAdminControlsPasswordLogin(t *testing.T) {
	a, h := newPasskeyTestApp(t)
	admin := sessionCookie(t, a, "root", true)
	user := sessionCookie(t, a, "alice", false)
	registerPasskey(t, h, user)

	// The user locks password login.
	rec := postForm(h, []*http.Cookie{user}, "/settings/security/password_login", url.Values{"allow": {"0"}})
	if !strings.HasSuffix(rec.Header().Get("Location"), "pkok=pw") {
		t.Fatalf("user disable: %s", rec.Header().Get("Location"))
	}

	// A non-admin cannot flip it.
	rec = postForm(h, []*http.Cookie{user}, "/admin/users/password_login", url.Values{"username": {"alice"}, "allow": {"1"}})
	if p, _ := a.passkeys.Load("alice"); p.AllowPassword() {
		t.Fatal("non-admin re-enabled password login")
	}

	// An admin can restore it.
	rec = postForm(h, []*http.Cookie{admin}, "/admin/users/password_login", url.Values{"username": {"alice"}, "allow": {"1"}})
	if !strings.HasSuffix(rec.Header().Get("Location"), "ok=1") {
		t.Fatalf("admin re-enable: %d %s", rec.Code, rec.Header().Get("Location"))
	}
	if p, _ := a.passkeys.Load("alice"); !p.AllowPassword() {
		t.Fatal("admin could not re-enable password login")
	}

	// An admin cannot leave a user with no way in.
	p, _ := a.passkeys.Load("alice")
	p.Credentials = nil
	_ = a.passkeys.Save("alice", p)
	rec = postForm(h, []*http.Cookie{admin}, "/admin/users/password_login", url.Values{"username": {"alice"}, "allow": {"0"}})
	if strings.HasSuffix(rec.Header().Get("Location"), "ok=1") {
		t.Fatal("admin disabled password login for a user without passkeys")
	}
	if p, _ := a.passkeys.Load("alice"); !p.AllowPassword() {
		t.Fatal("password login was disabled")
	}

	// The admin page offers the toggle (rendered directly: the account does
	// not exist in /etc/passwd on a development machine).
	data := &ViewData{Authed: true, Admin: true, EditUser: UserRow{Name: "alice", PasskeyCount: 1}}
	data.EditUser.PasswordLoginAllowed = false
	var buf bytes.Buffer
	if err := a.pages["admin_user_edit"].ExecuteTemplate(&buf, "layout", data); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(buf.String(), "Re-enable password login") {
		t.Fatal("admin edit page does not offer re-enabling password login")
	}
}

func TestRequestSchemeAndHost(t *testing.T) {
	cases := []struct {
		host, forwarded      string
		tls                  bool
		wantScheme, wantHost string
	}{
		{"lumgr.test:14392", "", false, "http", "lumgr.test"},
		{"lumgr.test", "https", false, "https", "lumgr.test"},
		{"lumgr.test", "https, http", false, "https", "lumgr.test"},
		{"lumgr.test:8443", "", true, "https", "lumgr.test"},
	}
	for _, c := range cases {
		r := httptest.NewRequest("GET", "http://"+c.host+"/", nil)
		if c.tls {
			r.TLS = &tls.ConnectionState{}
		}
		if c.forwarded != "" {
			r.Header.Set("X-Forwarded-Proto", c.forwarded)
		}
		if got := requestScheme(r); got != c.wantScheme {
			t.Errorf("%s: scheme = %s, want %s", c.host, got, c.wantScheme)
		}
		if got := hostWithoutPort(r.Host); got != c.wantHost {
			t.Errorf("%s: host = %s, want %s", c.host, got, c.wantHost)
		}
	}

	// No host at all is refused with a clear message.
	a, _ := newPasskeyTestApp(t)
	r := httptest.NewRequest("POST", "/", nil)
	r.Host = ""
	if _, _, err := a.webauthnFor(r); err == nil || !strings.Contains(err.Error(), "LUMGR_RP_ID") {
		t.Fatalf("empty host: err = %v", err)
	}
}
