package main

import (
	"container/list"
	"crypto/subtle"
	"errors"
	"fmt"
	"html"
	"net/url"
	"slices"
	"sync"
	"time"
)

const (
	authorizeURL  = "https://beamstream.gg/oauth/authorize"
	tokenURL      = "https://api.beamstream.gg/oauth/token"
	signInSeconds = 600
	tokenTimeout  = 10 * time.Second
	maxSessions   = 1000
	cookieName    = "beam_session"
	cookieFlags   = "Path=/; HttpOnly; Secure; SameSite=Lax"
	again         = ` <a href="/">Start again</a>.`
)

var routes = []string{"/", "/login", "/refresh", "/logout"}

// config holds the settings main reads from the environment.
type config struct{ clientID, clientSecret, redirectURI, scopes, listenHost, listenPort string }

// configFrom reads the settings through lookup (os.LookupEnv in main), with the defaults the README gives.
func configFrom(lookup func(string) (string, bool)) config {
	get := func(name, fallback string) string {
		if v, ok := lookup(name); ok {
			return v
		}
		return fallback
	}
	return config{
		clientID:     get("BEAM_CLIENT_ID", ""),
		clientSecret: get("BEAM_CLIENT_SECRET", ""),
		redirectURI:  get("BEAM_REDIRECT_URI", "http://localhost:8080/callback"),
		scopes:       get("BEAM_SCOPES", "channel:read"),
		listenHost:   get("HOST", "127.0.0.1"),
		listenPort:   get("PORT", "8080"),
	}
}

type answer struct {
	status   int
	html     string
	location string
	cookie   string
}

type signIn struct {
	state    string
	verifier string
	started  time.Time
}

type session struct {
	id        string
	signIn    *signIn
	tokens    *tokens
	expiresAt time.Time
}

// app serves the sign-in pages. The verifier, the state and the tokens stay in sessions, on this server; the
// browser holds only a random session id in an HttpOnly cookie.
type app struct {
	clientID, clientSecret, redirectURI, scopes string
	authorizeURL, tokenURL                      string
	tokenTimeout                                time.Duration
	callbackPath                                string
	now                                         func() time.Time

	mu       sync.Mutex
	sessions map[string]*list.Element
	order    *list.List // oldest first
}

func newApp(clientID, clientSecret, redirectURI, scopes string) (*app, error) {
	if clientID == "" || clientSecret == "" {
		return nil, errors.New("Set BEAM_CLIENT_ID and BEAM_CLIENT_SECRET.")
	}
	u, err := url.Parse(redirectURI)
	if err != nil {
		return nil, errors.New("BEAM_REDIRECT_URI is not a URL.")
	}
	if u.Path == "" || slices.Contains(routes, u.Path) {
		return nil, errors.New("BEAM_REDIRECT_URI needs a path of its own, such as /callback.")
	}
	return &app{
		clientID: clientID, clientSecret: clientSecret, redirectURI: redirectURI, scopes: scopes,
		authorizeURL: authorizeURL, tokenURL: tokenURL, tokenTimeout: tokenTimeout,
		callbackPath: u.Path, now: time.Now,
		sessions: map[string]*list.Element{}, order: list.New(),
	}, nil
}

func page(status int, body string) answer { return answer{status: status, html: body} }

func (a *app) get(id string) *session {
	if e, ok := a.sessions[id]; ok {
		return e.Value.(*session)
	}
	return nil
}

func (a *app) drop(id string) {
	if e, ok := a.sessions[id]; ok {
		a.order.Remove(e)
		delete(a.sessions, id)
	}
}

// open stores s under a new session id: one for each sign-in and again once signed in. Past maxSessions, the
// oldest session is dropped.
func (a *app) open(s *session) string {
	s.id = randomValue()
	a.mu.Lock()
	defer a.mu.Unlock()
	a.sessions[s.id] = a.order.PushBack(s)
	if a.order.Len() > maxSessions {
		a.drop(a.order.Front().Value.(*session).id)
	}
	return cookieName + "=" + s.id + "; " + cookieFlags
}

func (a *app) token(fields url.Values) (*tokens, string) {
	fields.Set("client_id", a.clientID)
	fields.Set("client_secret", a.clientSecret)
	return postToken(a.tokenURL, fields, a.tokenTimeout)
}

func (a *app) homePage(s *session) answer {
	if s == nil || s.tokens == nil {
		return page(200, `<p><a href="/login">Sign in with BEAM</a></p>`)
	}
	return page(200, fmt.Sprintf("<p>Signed in with BEAM. Granted scopes: %s.</p>", html.EscapeString(s.tokens.scope))+
		fmt.Sprintf("<p>The access token expires at %s.</p>", s.expiresAt.UTC().Format("2006-01-02T15:04:05Z"))+
		`<form method="post" action="/refresh"><button>Refresh the tokens</button></form>`+
		`<form method="post" action="/logout"><button>Sign out</button></form>`)
}

func (a *app) login(sessionID string) answer {
	a.mu.Lock()
	a.drop(sessionID)
	a.mu.Unlock()
	in := &signIn{state: randomValue(), verifier: randomValue(), started: a.now()}
	cookie := a.open(&session{signIn: in})
	query := url.Values{
		"response_type":         {"code"},
		"client_id":             {a.clientID},
		"redirect_uri":          {a.redirectURI},
		"scope":                 {a.scopes},
		"state":                 {in.state},
		"code_challenge":        {challengeOf(in.verifier)},
		"code_challenge_method": {"S256"},
	}
	return answer{status: 302, location: a.authorizeURL + "?" + query.Encode(), cookie: cookie}
}

func (a *app) callback(sessionID string, query url.Values) answer {
	// A state works once: the sign-in is taken out of its session before anything else is checked.
	a.mu.Lock()
	var in *signIn
	if s := a.get(sessionID); s != nil && s.signIn != nil {
		in = s.signIn
		a.drop(sessionID)
	}
	a.mu.Unlock()
	if in == nil || a.now().Sub(in.started) > signInSeconds*time.Second {
		return page(400, "<p>No sign-in is waiting in this browser."+again+"</p>")
	}
	state := query.Get("state")
	if state == "" || subtle.ConstantTimeCompare([]byte(state), []byte(in.state)) != 1 {
		return page(400, "<p>The state does not match this sign-in."+again+"</p>")
	}
	code := query.Get("code")
	if code == "" {
		reason := "no code"
		if query.Has("error") {
			reason = query.Get("error")
		}
		return page(400, "<p>BEAM did not sign you in: "+html.EscapeString(reason)+"."+again+"</p>")
	}
	got, reason := a.token(url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {code},
		"redirect_uri":  {a.redirectURI},
		"code_verifier": {in.verifier},
	})
	if got == nil {
		return page(502, "<p>Signing in failed: "+html.EscapeString(reason)+"."+again+"</p>")
	}
	cookie := a.open(&session{tokens: got, expiresAt: a.expiry(got)})
	return answer{status: 303, location: "/", cookie: cookie}
}

func (a *app) expiry(t *tokens) time.Time {
	return a.now().Add(time.Duration(t.expiresIn) * time.Second)
}

func (a *app) refresh(s *session) answer {
	a.mu.Lock()
	var refreshToken string
	if s != nil && s.tokens != nil {
		refreshToken = s.tokens.refresh
	}
	a.mu.Unlock()
	if refreshToken == "" {
		return answer{status: 303, location: "/"}
	}
	// Each refresh returns a new refresh token: keep it and drop the old one.
	got, reason := a.token(url.Values{"grant_type": {"refresh_token"}, "refresh_token": {refreshToken}})
	a.mu.Lock()
	defer a.mu.Unlock()
	if got != nil {
		s.tokens, s.expiresAt = got, a.expiry(got)
		return answer{status: 303, location: "/"}
	}
	// invalid_grant: the authorization has ended. Any other failure keeps the tokens for another try.
	if reason == "invalid_grant" {
		s.tokens = nil
	}
	return page(502, "<p>Refreshing failed: "+html.EscapeString(reason)+"."+again+"</p>")
}

func (a *app) handle(method, path string, query url.Values, sessionID string) answer {
	a.mu.Lock()
	s := a.get(sessionID)
	a.mu.Unlock()
	switch method + " " + path {
	case "GET /":
		a.mu.Lock()
		defer a.mu.Unlock()
		return a.homePage(s)
	case "GET /login":
		return a.login(sessionID)
	case "GET " + a.callbackPath:
		return a.callback(sessionID, query)
	case "POST /refresh":
		return a.refresh(s)
	case "POST /logout":
		a.mu.Lock()
		a.drop(sessionID)
		a.mu.Unlock()
		return answer{status: 303, location: "/", cookie: cookieName + "=; Max-Age=0; " + cookieFlags}
	}
	switch path {
	case "/", "/login", a.callbackPath, "/refresh", "/logout":
		return page(405, "<p>Method not allowed.</p>")
	}
	return page(404, "<p>Not found.</p>")
}
