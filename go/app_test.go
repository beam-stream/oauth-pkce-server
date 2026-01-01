package main

import (
	"bufio"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

const (
	testClientID     = "app_48201771"
	testClientSecret = "beam_cs_not_a_real_secret"
	testRedirectURI  = "http://localhost:8080/callback"
	firstCode        = "code-1"
)

var unreserved = regexp.MustCompile(`^[A-Za-z0-9\-._~]{43,128}$`)

func s256(v string) string {
	sum := sha256.Sum256([]byte(v))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// TestMain runs main() itself when a test starts this binary with RUN_MAIN=1.
func TestMain(m *testing.M) {
	if os.Getenv("RUN_MAIN") == "1" {
		main()
		return
	}
	os.Exit(m.Run())
}

type issued struct{ challenge, redirectURI string }

// fakeBeam stands in for BEAM's token endpoint: codes work once, each refresh token works once.
type fakeBeam struct {
	mu    sync.Mutex
	forms []url.Values
	codes map[string]issued
	live  map[string]bool
	mode  string
	next  int
	gets  int
	srv   *httptest.Server
}

func newFakeBeam() *fakeBeam {
	f := &fakeBeam{codes: map[string]issued{}, live: map[string]bool{}, mode: "ok", next: 1}
	f.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			f.mu.Lock()
			f.gets++
			f.mu.Unlock()
			_ = json.NewEncoder(w).Encode(f.pair())
			return
		}
		_ = r.ParseForm()
		f.mu.Lock()
		f.forms = append(f.forms, r.PostForm)
		mode := f.mode
		f.mu.Unlock()
		if mode == "redirect" {
			http.Redirect(w, r, "/elsewhere", http.StatusFound)
			return
		}
		if mode == "trickle" {
			w.WriteHeader(200)
			for range 8 {
				_, _ = w.Write([]byte(" "))
				w.(http.Flusher).Flush()
				time.Sleep(400 * time.Millisecond)
			}
			_ = json.NewEncoder(w).Encode(f.pair())
			return
		}
		if mode == "slow" {
			time.Sleep(3 * time.Second)
		}
		status, body := f.answer(mode, r.PostForm)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(body)
	}))
	return f
}

func (f *fakeBeam) answer(mode string, form url.Values) (int, map[string]any) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if mode == "down" {
		return 500, map[string]any{}
	}
	if mode == "malformed" {
		return 200, map[string]any{"token_type": "Bearer"}
	}
	if form.Get("client_id") != testClientID || form.Get("client_secret") != testClientSecret {
		return 401, map[string]any{"error": "invalid_client"}
	}
	pair := f.newPair
	switch form.Get("grant_type") {
	case "authorization_code":
		code, ok := f.codes[form.Get("code")]
		delete(f.codes, form.Get("code"))
		if ok && code.redirectURI == form.Get("redirect_uri") && s256(form.Get("code_verifier")) == code.challenge {
			return 200, pair()
		}
		return 400, map[string]any{"error": "invalid_grant"}
	case "refresh_token":
		if f.live[form.Get("refresh_token")] {
			delete(f.live, form.Get("refresh_token"))
			return 200, pair()
		}
		return 400, map[string]any{"error": "invalid_grant"}
	}
	return 400, map[string]any{"error": "unsupported_grant_type"}
}

// newPair issues a token pair. The caller must hold f.mu.
func (f *fakeBeam) newPair() map[string]any {
	n := f.next
	f.next++
	f.live[fmt.Sprintf("beam_rt_%d", n)] = true
	return map[string]any{
		"access_token": fmt.Sprintf("beam_at_%d", n), "token_type": "Bearer", "expires_in": 3600,
		"refresh_token": fmt.Sprintf("beam_rt_%d", n), "scope": "channel:read",
	}
}

func (f *fakeBeam) pair() map[string]any {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.newPair()
}

func (f *fakeBeam) getCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.gets
}

func (f *fakeBeam) formCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.forms)
}

func (f *fakeBeam) lastForm() url.Values {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.forms[len(f.forms)-1]
}

func (f *fakeBeam) set(mode string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.mode = mode
}

type reply struct {
	status                    int
	location, setCookie, body string
	cookie                    string
}

type harness struct {
	t     *testing.T
	fake  *fakeBeam
	pages *app
	base  string
	path  string
	clock time.Time
	clk   sync.Mutex
	seen  []reply
}

func newHarness(t *testing.T, timeout time.Duration) *harness {
	t.Helper()
	return newHarnessAt(t, timeout, testRedirectURI)
}

func newHarnessAt(t *testing.T, timeout time.Duration, redirectURI string) *harness {
	t.Helper()
	h := &harness{t: t, fake: newFakeBeam(), clock: time.Unix(1_800_000_000, 0)}
	u, err := url.Parse(redirectURI)
	if err != nil {
		t.Fatal(err)
	}
	h.path = u.Path
	a, err := newApp(testClientID, testClientSecret, redirectURI, "channel:read")
	if err != nil {
		t.Fatal(err)
	}
	a.tokenURL = h.fake.srv.URL + "/oauth/token"
	a.tokenTimeout = timeout
	a.now = func() time.Time { h.clk.Lock(); defer h.clk.Unlock(); return h.clock }
	h.pages = a
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := newServer("", a)
	go srv.Serve(ln)
	h.base = "http://" + ln.Addr().String()
	t.Cleanup(func() { srv.Close(); h.fake.srv.CloseClientConnections(); h.fake.srv.Close() })
	return h
}

func (h *harness) advance(d time.Duration) {
	h.clk.Lock()
	defer h.clk.Unlock()
	h.clock = h.clock.Add(d)
}

var client = &http.Client{
	Timeout:       8 * time.Second,
	CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
}

func (h *harness) do(method, path, cookie string) reply {
	h.t.Helper()
	req, _ := http.NewRequest(method, h.base+path, nil)
	if cookie != "" {
		req.Header.Set("Cookie", cookie)
	}
	res, err := client.Do(req)
	if err != nil {
		h.t.Fatal(err)
	}
	defer res.Body.Close()
	body, _ := io.ReadAll(res.Body)
	r := reply{status: res.StatusCode, location: res.Header.Get("Location"), setCookie: res.Header.Get("Set-Cookie"), body: string(body)}
	r.cookie, _, _ = strings.Cut(r.setCookie, ";")
	h.seen = append(h.seen, r)
	return r
}

type started struct {
	login  reply
	params url.Values
	code   string
}

// start begins a sign-in and registers code with the fake for it, as BEAM would issue one after consent.
func (h *harness) start(code string) started {
	login := h.do("GET", "/login", "")
	u, err := url.Parse(login.location)
	if err != nil {
		h.t.Fatal(err)
	}
	params := u.Query()
	h.fake.mu.Lock()
	h.fake.codes[code] = issued{challenge: params.Get("code_challenge"), redirectURI: params.Get("redirect_uri")}
	h.fake.mu.Unlock()
	return started{login, params, code}
}

func (h *harness) finish(s started) reply {
	return h.do("GET", h.path+"?code="+s.code+"&state="+s.params.Get("state"), s.login.cookie)
}

func expect(t *testing.T, got, want any) {
	t.Helper()
	if got != want {
		t.Fatalf("got %v, want %v", got, want)
	}
}

func expectIn(t *testing.T, text, part string) {
	t.Helper()
	if !strings.Contains(text, part) {
		t.Fatalf("%q does not contain %q", text, part)
	}
}

func TestTheChallengeMatchesTheRFCExampleAndEachVerifierIsNew(t *testing.T) {
	expect(t, challengeOf("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"), "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM")
	v := randomValue()
	expect(t, unreserved.MatchString(v), true)
	expect(t, v != randomValue(), true)
}

func TestSignInSendsTheBrowserToBEAMWithAChallengeStateAndExactRedirect(t *testing.T) {
	h := newHarness(t, tokenTimeout)
	s := h.start(firstCode)
	expect(t, s.login.status, 302)
	expect(t, strings.HasPrefix(s.login.location, "https://beamstream.gg/oauth/authorize?"), true)
	keys := []string{}
	for k := range s.params {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	expect(t, strings.Join(keys, ","), "client_id,code_challenge,code_challenge_method,redirect_uri,response_type,scope,state")
	expect(t, s.params.Get("response_type"), "code")
	expect(t, s.params.Get("client_id"), testClientID)
	expect(t, s.params.Get("redirect_uri"), testRedirectURI)
	expect(t, s.params.Get("scope"), "channel:read")
	expect(t, s.params.Get("code_challenge_method"), "S256")
	expect(t, regexp.MustCompile(`^[A-Za-z0-9_-]{43}$`).MatchString(s.params.Get("code_challenge")), true)
	expect(t, unreserved.MatchString(s.params.Get("state")), true)
	cookie := regexp.MustCompile(`^beam_session=[A-Za-z0-9_-]{43}; Path=/; HttpOnly; Secure; SameSite=Lax$`)
	expect(t, cookie.MatchString(s.login.setCookie), true)
}

func TestCallbackExchangesTheCodeWithTheKeptVerifierAndSignsInUnderANewSessionID(t *testing.T) {
	h := newHarness(t, tokenTimeout)
	s := h.start(firstCode)
	done := h.finish(s)
	expect(t, done.status, 303)
	expect(t, done.location, "/")
	expect(t, done.cookie != s.login.cookie, true)
	form := h.fake.lastForm()
	keys := []string{}
	for k := range form {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	expect(t, strings.Join(keys, ","), "client_id,client_secret,code,code_verifier,grant_type,redirect_uri")
	expect(t, form.Get("grant_type"), "authorization_code")
	expect(t, form.Get("redirect_uri"), testRedirectURI)
	expect(t, form.Get("client_secret"), testClientSecret)
	expect(t, unreserved.MatchString(form.Get("code_verifier")), true)
	expect(t, s256(form.Get("code_verifier")), s.params.Get("code_challenge"))
	home := h.do("GET", "/", done.cookie)
	expectIn(t, home.body, "Signed in with BEAM. Granted scopes: channel:read.")
	expectIn(t, home.body, "The access token expires at 2027-01-15T09:00:00Z.")
	expectIn(t, h.do("GET", "/", s.login.cookie).body, "Sign in with BEAM")
	// The verifier, the tokens and the client secret never reach the browser: not in a URL, a cookie or a page.
	for _, r := range h.seen {
		text := r.location + " " + r.setCookie + " " + r.body
		for _, secret := range []string{form.Get("code_verifier"), "beam_at_", "beam_rt_", testClientSecret} {
			expect(t, strings.Contains(text, secret), false)
		}
	}
}

func TestCallbackWithoutStateIsRefusedAndExchangesNothing(t *testing.T) {
	h := newHarness(t, tokenTimeout)
	s := h.start(firstCode)
	done := h.do("GET", "/callback?code="+s.code, s.login.cookie)
	expect(t, done.status, 400)
	expectIn(t, done.body, "The state does not match this sign-in.")
	expect(t, h.fake.formCount(), 0)
}

func TestWrongStateIsRefusedAndTheSignInCannotBeFinishedAfterIt(t *testing.T) {
	h := newHarness(t, tokenTimeout)
	s := h.start(firstCode)
	wrong := h.do("GET", "/callback?code="+s.code+"&state="+randomValue(), s.login.cookie)
	expect(t, wrong.status, 400)
	expectIn(t, wrong.body, "The state does not match this sign-in.")
	right := h.finish(s)
	expect(t, right.status, 400)
	expectIn(t, right.body, "No sign-in is waiting in this browser.")
	expect(t, h.fake.formCount(), 0)
}

func TestAStateWorksOnce(t *testing.T) {
	h := newHarness(t, tokenTimeout)
	s := h.start(firstCode)
	h.finish(s)
	again := h.finish(s)
	expect(t, again.status, 400)
	expectIn(t, again.body, "No sign-in is waiting in this browser.")
	expect(t, h.fake.formCount(), 1)
}

func TestACodeBEAMHasAlreadyUsedFailsTheExchangeAndSignsNobodyIn(t *testing.T) {
	h := newHarness(t, tokenTimeout)
	h.finish(h.start(firstCode))
	login := h.do("GET", "/login", "")
	u, _ := url.Parse(login.location)
	done := h.do("GET", "/callback?code="+firstCode+"&state="+u.Query().Get("state"), login.cookie)
	expect(t, done.status, 502)
	expectIn(t, done.body, "Signing in failed: invalid_grant.")
	expect(t, done.setCookie, "")
	expect(t, h.fake.formCount(), 2)
}

func TestCallbackWithNoSessionCookieOrAfterMoreThanTenMinutesIsRefused(t *testing.T) {
	expect(t, signInSeconds, 600)
	h := newHarness(t, tokenTimeout)
	s := h.start(firstCode)
	bare := h.do("GET", "/callback?code="+s.code+"&state="+s.params.Get("state"), "")
	expect(t, bare.status, 400)
	expectIn(t, bare.body, "No sign-in is waiting in this browser.")
	fresh := h.start(firstCode)
	h.advance(600 * time.Second)
	expect(t, h.finish(fresh).status, 303)
	late := h.start("code-2")
	h.advance(601 * time.Second)
	expect(t, h.finish(late).status, 400)
	expect(t, h.fake.formCount(), 1)
}

func TestAnErrorFromBEAMIsShownByItsCodeOnceTheStateMatches(t *testing.T) {
	h := newHarness(t, tokenTimeout)
	s := h.start(firstCode)
	done := h.do("GET", "/callback?error=access_denied&error_description=x&state="+s.params.Get("state"), s.login.cookie)
	expect(t, done.status, 400)
	expectIn(t, done.body, "BEAM did not sign you in: access_denied.")
	expect(t, h.fake.formCount(), 0)
}

func TestRefreshSendsTheRefreshTokenWithTheClientSecretAndKeepsTheNewOne(t *testing.T) {
	h := newHarness(t, tokenTimeout)
	done := h.finish(h.start(firstCode))
	h.advance(1800 * time.Second)
	for _, want := range []string{"beam_rt_1", "beam_rt_2"} {
		res := h.do("POST", "/refresh", done.cookie)
		expect(t, res.status, 303)
		form := h.fake.lastForm()
		expect(t, form.Get("grant_type"), "refresh_token")
		expect(t, form.Get("refresh_token"), want)
		expect(t, form.Get("client_secret"), testClientSecret)
	}
	expectIn(t, h.do("GET", "/", done.cookie).body, "The access token expires at 2027-01-15T09:30:00Z.")
}

func TestInvalidGrantOnRefreshSignsOutAndAFailedAnswerKeepsTheTokens(t *testing.T) {
	h := newHarness(t, tokenTimeout)
	done := h.finish(h.start(firstCode))
	h.fake.set("down")
	down := h.do("POST", "/refresh", done.cookie)
	expect(t, down.status, 502)
	expectIn(t, down.body, "Refreshing failed: HTTP 500.")
	h.fake.set("ok")
	h.fake.mu.Lock()
	clear(h.fake.live)
	h.fake.mu.Unlock()
	refused := h.do("POST", "/refresh", done.cookie)
	expect(t, h.fake.lastForm().Get("refresh_token"), "beam_rt_1")
	expect(t, refused.status, 502)
	expectIn(t, refused.body, "Refreshing failed: invalid_grant.")
	expectIn(t, h.do("GET", "/", done.cookie).body, "Sign in with BEAM")
}

func TestTheTokenRequestGivesUpAfterItsTimeoutTenSecondsAsShipped(t *testing.T) {
	expect(t, tokenTimeout, 10*time.Second)
	h := newHarness(t, time.Second)
	h.fake.set("slow")
	begun := time.Now()
	done := h.finish(h.start(firstCode))
	expect(t, done.status, 502)
	expectIn(t, done.body, "Signing in failed: no answer.")
	expect(t, time.Since(begun) < 2500*time.Millisecond, true)
	h.fake.set("trickle")
	begun = time.Now()
	done = h.finish(h.start("code-2"))
	expectIn(t, done.body, "Signing in failed: no answer.")
	expect(t, time.Since(begun) < 2500*time.Millisecond, true)
}

func TestTheCallbackIsAnsweredOnThePathOfTheConfiguredRedirectURI(t *testing.T) {
	const redirectURI = "http://localhost:8080/auth/done"
	h := newHarnessAt(t, tokenTimeout, redirectURI)
	s := h.start(firstCode)
	expect(t, s.params.Get("redirect_uri"), redirectURI)
	expect(t, h.finish(s).status, 303)
	expect(t, h.fake.lastForm().Get("redirect_uri"), redirectURI)
	expect(t, h.do("GET", "/callback", "").status, 404)
}

func TestARedirectURIOnOneOfTheServersOwnPathsIsRefusedAtStart(t *testing.T) {
	for _, path := range []string{"", "/", "/login", "/refresh", "/logout"} {
		_, err := newApp(testClientID, testClientSecret, "http://localhost:8080"+path, "channel:read")
		if err == nil {
			t.Fatalf("%q was accepted", path)
		}
		expect(t, err.Error(), "BEAM_REDIRECT_URI needs a path of its own, such as /callback.")
	}
}

func TestAnOKAnswerWithoutTheTokensFailsTheExchangeWithUnexpectedAnswer(t *testing.T) {
	h := newHarness(t, tokenTimeout)
	h.fake.set("malformed")
	done := h.finish(h.start(firstCode))
	expect(t, done.status, 502)
	expectIn(t, done.body, "Signing in failed: unexpected answer.")
	expect(t, done.setCookie, "")
}

func TestTheTokenRequestDoesNotFollowARedirect(t *testing.T) {
	h := newHarness(t, tokenTimeout)
	h.fake.set("redirect")
	done := h.finish(h.start(firstCode))
	expect(t, done.status, 502)
	expectIn(t, done.body, "Signing in failed: HTTP 302.")
	expect(t, h.fake.getCount(), 0)
}

func TestAtMostAThousandSessionsAreKeptTheOldestDroppedFirst(t *testing.T) {
	expect(t, maxSessions, 1000)
	h := newHarness(t, tokenTimeout)
	first := h.start(firstCode)
	for range maxSessions - 1 {
		h.do("GET", "/login", "")
	}
	expect(t, h.finish(first).status, 303)
	oldest := h.start("code-2")
	for range maxSessions {
		h.do("GET", "/login", "")
	}
	expect(t, h.finish(oldest).status, 400)
	expect(t, h.fake.formCount(), 1)
}

func TestSignOutEndsTheSessionAndClearsTheCookie(t *testing.T) {
	h := newHarness(t, tokenTimeout)
	done := h.finish(h.start(firstCode))
	out := h.do("POST", "/logout", done.cookie)
	expect(t, out.status, 303)
	expect(t, out.setCookie, "beam_session=; Max-Age=0; Path=/; HttpOnly; Secure; SameSite=Lax")
	expectIn(t, h.do("GET", "/", done.cookie).body, "Sign in with BEAM")
}

func TestAnUnknownPathGetsNotFoundAndAWrongMethodNotAllowed(t *testing.T) {
	h := newHarness(t, tokenTimeout)
	expect(t, h.do("GET", "/nothing", "").status, 404)
	expect(t, h.do("GET", "/refresh", "").status, 405)
	expect(t, h.do("POST", "/login", "").status, 405)
}

func TestTheDefaultsAreTheOnesTheReadmeGives(t *testing.T) {
	got := configFrom(func(string) (string, bool) { return "", false })
	expect(t, got, config{
		redirectURI: testRedirectURI, scopes: "channel:read", listenHost: "127.0.0.1", listenPort: "8080",
	})
}

func runMain(t *testing.T, env ...string) (*exec.Cmd, io.ReadCloser) {
	t.Helper()
	cmd := exec.Command(os.Args[0], "-test.run=^$")
	for _, kv := range os.Environ() {
		if !strings.HasPrefix(kv, "BEAM_") && !strings.HasPrefix(kv, "HOST=") {
			cmd.Env = append(cmd.Env, kv)
		}
	}
	cmd.Env = append(cmd.Env, append([]string{"RUN_MAIN=1", "PORT=0"}, env...)...)
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	cmd.Stderr = cmd.Stdout
	return cmd, out
}

func TestMainStopsAtStartWithoutTheClientIDAndSecret(t *testing.T) {
	cmd, out := runMain(t, "BEAM_CLIENT_ID="+testClientID)
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	text, _ := io.ReadAll(out)
	err := cmd.Wait()
	expect(t, cmd.ProcessState.ExitCode(), 1)
	expect(t, err != nil, true)
	expect(t, strings.TrimSpace(string(text)), "Set BEAM_CLIENT_ID and BEAM_CLIENT_SECRET.")
}

func TestMainDefaultsToLoopbackChannelReadAndCallbackAndNeverPrintsTheClientSecret(t *testing.T) {
	cmd, out := runMain(t, "BEAM_CLIENT_ID="+testClientID, "BEAM_CLIENT_SECRET="+testClientSecret)
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	reader := bufio.NewReader(out)
	line, _ := reader.ReadString('\n')
	m := regexp.MustCompile(`^Listening on 127\.0\.0\.1:(\d+)\n$`).FindStringSubmatch(line)
	if m == nil {
		_ = cmd.Process.Kill()
		t.Fatalf("unexpected first line %q", line)
	}
	res, err := client.Get("http://127.0.0.1:" + m[1] + "/login")
	var location string
	if err == nil {
		res.Body.Close()
		expect(t, res.StatusCode, 302)
		location = res.Header.Get("Location")
	}
	_ = cmd.Process.Kill()
	rest, _ := io.ReadAll(reader)
	_ = cmd.Wait()
	if err != nil {
		t.Fatal(err)
	}
	u, err := url.Parse(location)
	if err != nil {
		t.Fatal(err)
	}
	expect(t, u.Query().Get("scope"), "channel:read")
	expect(t, u.Query().Get("redirect_uri"), testRedirectURI)
	expect(t, strings.Contains(line+string(rest), testClientSecret), false)
}
