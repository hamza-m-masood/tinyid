package server

import (
	"html/template"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/bcrypt"

	"github.com/hamza-m-masood/tinyid/internal/config"
	"github.com/hamza-m-masood/tinyid/internal/storage"
)

const sessionCookieName = "tinyid_session"

// dummyBcryptHash runs on unknown usernames so failed login timing does not
// reveal whether a username exists.
var dummyBcryptHash = []byte("$2a$10$xT.lgf0egiBpaBOMQEhvp.83ZmFeu5lw0jj36k5Zeec841tUyvGEW")

var (
	loginTmpl = template.Must(template.New("login").Parse(`<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Sign in — tinyid</title>
<style>body{font-family:system-ui,sans-serif;max-width:360px;margin:4rem auto;padding:0 1rem}
label{display:block;margin:.75rem 0 .25rem}input{width:100%;padding:.5rem;box-sizing:border-box}
button{margin-top:1rem;width:100%;padding:.6rem;cursor:pointer}.err{color:#b00020;margin:.5rem 0}</style>
</head><body><h1>Sign in</h1>
{{if .Error}}<p class="err">{{.Error}}</p>{{end}}
<form method="post" action="/login">
<input type="hidden" name="return_to" value="{{.ReturnTo}}">
<label for="username">Username</label><input id="username" name="username" value="{{.Username}}" autocomplete="username" required autofocus>
<label for="password">Password</label><input id="password" name="password" type="password" autocomplete="current-password" required>
<button type="submit">Sign in</button>
</form></body></html>`))

	messageTmpl = template.Must(template.New("msg").Parse(`<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>{{.Title}} — tinyid</title>
<style>body{font-family:system-ui,sans-serif;max-width:480px;margin:4rem auto;padding:0 1rem}</style>
</head><body><h1>{{.Title}}</h1><p>{{.Body}}</p></body></html>`))
)

func renderMessage(w http.ResponseWriter, status int, title, body string) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	_ = messageTmpl.Execute(w, struct{ Title, Body string }{title, body})
}

func (s *Server) renderLogin(w http.ResponseWriter, status int, username, returnTo, errMsg string) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = loginTmpl.Execute(w, struct{ Username, ReturnTo, Error string }{username, returnTo, errMsg})
}

func (s *Server) handleLoginGet(w http.ResponseWriter, r *http.Request) {
	s.renderLogin(w, http.StatusOK, "", safeReturnTo(r.URL.Query().Get("return_to")), "")
}

func (s *Server) handleLoginPost(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		renderMessage(w, http.StatusBadRequest, "Bad Request", "Malformed form body.")
		return
	}
	username := strings.TrimSpace(r.PostFormValue("username"))
	password := r.PostFormValue("password")
	returnTo := safeReturnTo(r.PostFormValue("return_to"))
	ip := clientIP(r)

	if retryAfter, ok := s.limiter.allowIP(ip); !ok {
		s.audit(slog.LevelWarn, r, "login_rate_limited", "denied", "", username, "ip rate limit exceeded")
		w.Header().Set("Retry-After", strconv.Itoa(retryAfter))
		s.renderLogin(w, http.StatusTooManyRequests, username, returnTo, "Too many login attempts. Please try again later.")
		return
	}
	if retryAfter, locked := s.limiter.isLocked(username); locked {
		s.audit(slog.LevelWarn, r, "login_locked", "denied", "", username, "account temporarily locked")
		w.Header().Set("Retry-After", strconv.Itoa(retryAfter))
		s.renderLogin(w, http.StatusTooManyRequests, username, returnTo, "Account temporarily locked due to repeated failed attempts.")
		return
	}

	user, found := s.users.GetUserByUsername(username)
	hash := dummyBcryptHash
	if found {
		hash = []byte(user.PasswordHash)
	}
	pwErr := bcrypt.CompareHashAndPassword(hash, []byte(password))
	if !found || pwErr != nil {
		s.limiter.recordFailure(username)
		s.audit(slog.LevelWarn, r, "login_failure", "denied", "", username, "invalid credentials")
		s.renderLogin(w, http.StatusUnauthorized, username, returnTo, "Invalid username or password.")
		return
	}

	s.limiter.resetUser(username)
	sessID, err := randomToken(32)
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	now := time.Now().UTC()
	ttl := s.cfg.EffectiveSessionTTL()
	if err := s.store.SaveSession(r.Context(), storage.Session{
		ID:        sessID,
		Sub:       user.Sub,
		AuthTime:  now,
		ExpiresAt: now.Add(ttl),
	}); err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}

	s.setSessionCookie(w, sessID, int(ttl.Seconds()))
	s.audit(slog.LevelInfo, r, "login_success", "success", "", user.Sub, "")

	if returnTo == "" {
		renderMessage(w, http.StatusOK, "Signed in", "You are signed in as "+user.PreferredUsername+".")
		return
	}
	http.Redirect(w, r, returnTo, http.StatusSeeOther)
}

// handleLogout implements OIDC RP-Initiated Logout 1.0 (end_session_endpoint).
func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	_ = r.ParseForm()
	idTokenHint := r.FormValue("id_token_hint")
	postLogoutURI := r.FormValue("post_logout_redirect_uri")
	clientID := r.FormValue("client_id")
	state := r.FormValue("state")

	var sub string
	if idTokenHint != "" {
		var hint struct {
			Iss string `json:"iss"`
			Sub string `json:"sub"`
			Aud any    `json:"aud"`
		}
		if err := s.keys.VerifyJWT(idTokenHint, &hint); err != nil || hint.Iss != s.cfg.Issuer {
			renderMessage(w, http.StatusBadRequest, "Invalid Logout Request", "Invalid id_token_hint.")
			return
		}
		sub = hint.Sub
		hintAud, _ := hint.Aud.(string)
		if clientID != "" && hintAud != "" && clientID != hintAud {
			renderMessage(w, http.StatusBadRequest, "Invalid Logout Request", "client_id does not match id_token_hint.")
			return
		}
		if clientID == "" {
			clientID = hintAud
		}
	}
	setClientID(r, clientID)

	if c, err := r.Cookie(sessionCookieName); err == nil && c.Value != "" {
		if sess, err := s.store.GetSession(r.Context(), c.Value); err == nil && sub == "" {
			sub = sess.Sub
		}
		_ = s.store.DeleteSession(r.Context(), c.Value)
	}
	s.setSessionCookie(w, "", -1)
	s.audit(slog.LevelInfo, r, "logout", "success", clientID, sub, "")

	if postLogoutURI != "" {
		client, ok := s.clients.GetClient(clientID)
		if !ok || !slices.Contains(client.PostLogoutRedirectURIs, postLogoutURI) {
			renderMessage(w, http.StatusBadRequest, "Invalid Logout Request", "Unregistered post_logout_redirect_uri.")
			return
		}
		dest, err := url.Parse(postLogoutURI)
		if err != nil {
			renderMessage(w, http.StatusBadRequest, "Invalid Logout Request", "Malformed post_logout_redirect_uri.")
			return
		}
		if state != "" {
			q := dest.Query()
			q.Set("state", state)
			dest.RawQuery = q.Encode()
		}
		http.Redirect(w, r, dest.String(), http.StatusFound)
		return
	}

	renderMessage(w, http.StatusOK, "Signed out", "You have been signed out.")
}

func (s *Server) setSessionCookie(w http.ResponseWriter, value string, maxAge int) {
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    value,
		Path:     "/",
		MaxAge:   maxAge,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Secure:   strings.HasPrefix(s.cfg.Issuer, "https://"),
	})
}

func (s *Server) currentSession(r *http.Request) (storage.Session, bool) {
	c, err := r.Cookie(sessionCookieName)
	if err != nil || c.Value == "" {
		return storage.Session{}, false
	}
	sess, err := s.store.GetSession(r.Context(), c.Value)
	if err != nil {
		return storage.Session{}, false
	}
	return sess, true
}

func safeReturnTo(raw string) string {
	if raw == "" || !strings.HasPrefix(raw, "/") || strings.HasPrefix(raw, "//") || strings.HasPrefix(raw, "/\\") {
		return ""
	}
	return raw
}

// loginLimiter enforces per-IP rate limiting and per-username lockout on POST /login.
type loginLimiter struct {
	mu          sync.Mutex
	maxFailures int
	lockout     time.Duration
	ipPerMin    int
	ipHits      map[string][]time.Time
	userState   map[string]*userLockState
}

type userLockState struct {
	failures    int
	lockedUntil time.Time
}

func newLoginLimiter(cfg config.LoginRateLimitConfig) *loginLimiter {
	maxFail := cfg.MaxFailures
	if maxFail <= 0 {
		maxFail = 5
	}
	lockout := cfg.LockoutDuration
	if lockout <= 0 {
		lockout = 5 * time.Minute
	}
	ipPerMin := cfg.IPRequestsPerMinute
	if ipPerMin <= 0 {
		ipPerMin = 20
	}
	return &loginLimiter{
		maxFailures: maxFail,
		lockout:     lockout,
		ipPerMin:    ipPerMin,
		ipHits:      map[string][]time.Time{},
		userState:   map[string]*userLockState{},
	}
}

func (l *loginLimiter) allowIP(ip string) (retryAfterSec int, ok bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	cutoff := now.Add(-time.Minute)
	hits := l.ipHits[ip]
	kept := hits[:0]
	for _, t := range hits {
		if t.After(cutoff) {
			kept = append(kept, t)
		}
	}
	if len(kept) >= l.ipPerMin {
		l.ipHits[ip] = kept
		wait := int(time.Until(kept[0].Add(time.Minute)).Seconds()) + 1
		if wait < 1 {
			wait = 1
		}
		return wait, false
	}
	l.ipHits[ip] = append(kept, now)
	return 0, true
}

func (l *loginLimiter) isLocked(username string) (retryAfterSec int, locked bool) {
	if username == "" {
		return 0, false
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	st, ok := l.userState[username]
	if !ok || !time.Now().Before(st.lockedUntil) {
		return 0, false
	}
	wait := int(time.Until(st.lockedUntil).Seconds()) + 1
	if wait < 1 {
		wait = 1
	}
	return wait, true
}

func (l *loginLimiter) recordFailure(username string) {
	if username == "" {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	st := l.userState[username]
	if st == nil {
		st = &userLockState{}
		l.userState[username] = st
	}
	st.failures++
	if st.failures >= l.maxFailures {
		st.failures = 0
		st.lockedUntil = time.Now().Add(l.lockout)
	}
}

func (l *loginLimiter) resetUser(username string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.userState, username)
}
