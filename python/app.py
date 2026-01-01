import hmac
import html
import threading
import time
import urllib.parse
from datetime import datetime, timezone

from exchange import post_token
from pkce import challenge_of, random_value

AUTHORIZE_URL = "https://beamstream.gg/oauth/authorize"
TOKEN_URL = "https://api.beamstream.gg/oauth/token"
SIGN_IN_SECONDS = 600
TOKEN_SECONDS = 10
MAX_SESSIONS = 1000
COOKIE = "beam_session"
FLAGS = "Path=/; HttpOnly; Secure; SameSite=Lax"
ROUTES = ("/", "/login", "/refresh", "/logout")
AGAIN = ' <a href="/">Start again</a>.'


def page(status, body):
    return {"status": status, "html": body}


def utc(seconds):
    return datetime.fromtimestamp(seconds, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


# The settings main reads from the environment, with the defaults the README gives.
def config(env):
    return {
        "client_id": env.get("BEAM_CLIENT_ID"),
        "client_secret": env.get("BEAM_CLIENT_SECRET"),
        "redirect_uri": env.get("BEAM_REDIRECT_URI", "http://localhost:8080/callback"),
        "scopes": env.get("BEAM_SCOPES", "channel:read"),
        "host": env.get("HOST", "127.0.0.1"),
        "port": int(env.get("PORT", "8080")),
    }


# Returns handle(method, path, query, session_id) -> answer for the sign-in pages. The verifier, the state and the
# tokens stay in `sessions`, on this server; the browser holds only a random session id in an HttpOnly cookie.
def make_app(
    client_id,
    client_secret,
    redirect_uri,
    scopes,
    authorize_url=AUTHORIZE_URL,
    token_url=TOKEN_URL,
    token_seconds=TOKEN_SECONDS,
    now=time.time,
):
    if not client_id or not client_secret:
        raise ValueError("Set BEAM_CLIENT_ID and BEAM_CLIENT_SECRET.")
    callback_path = urllib.parse.urlsplit(redirect_uri).path
    if callback_path in ("", *ROUTES):
        raise ValueError("BEAM_REDIRECT_URI needs a path of its own, such as /callback.")
    sessions = {}
    lock = threading.Lock()

    def token(fields):
        return post_token(token_url, {**fields, "client_id": client_id, "client_secret": client_secret}, token_seconds)

    # A new session id for each sign-in and again once signed in. Past MAX_SESSIONS, the oldest session is dropped.
    def open_session(session):
        session_id = random_value()
        with lock:
            sessions[session_id] = session
            if len(sessions) > MAX_SESSIONS:
                del sessions[next(iter(sessions))]
        return f"{COOKIE}={session_id}; {FLAGS}"

    def signed_in(tokens):
        return {"tokens": tokens, "expires_at": now() + tokens["expires_in"]}

    def home(session):
        if not session or "tokens" not in session:
            return page(200, '<p><a href="/login">Sign in with BEAM</a></p>')
        return page(
            200,
            f"<p>Signed in with BEAM. Granted scopes: {html.escape(session['tokens']['scope'])}.</p>"
            f"<p>The access token expires at {utc(session['expires_at'])}.</p>"
            '<form method="post" action="/refresh"><button>Refresh the tokens</button></form>'
            '<form method="post" action="/logout"><button>Sign out</button></form>',
        )

    def login(session_id):
        with lock:
            sessions.pop(session_id, None)
        state = random_value()
        verifier = random_value()
        cookie = open_session({"sign_in": {"state": state, "verifier": verifier, "started": now()}})
        query = urllib.parse.urlencode(
            {
                "response_type": "code",
                "client_id": client_id,
                "redirect_uri": redirect_uri,
                "scope": scopes,
                "state": state,
                "code_challenge": challenge_of(verifier),
                "code_challenge_method": "S256",
            }
        )
        return {"status": 302, "location": f"{authorize_url}?{query}", "cookie": cookie}

    def callback(session_id, query):
        # A state works once: the sign-in is taken out of its session before anything else is checked.
        with lock:
            sign_in = sessions.get(session_id, {}).get("sign_in")
            if sign_in:
                del sessions[session_id]
        if not sign_in or now() - sign_in["started"] > SIGN_IN_SECONDS:
            return page(400, f"<p>No sign-in is waiting in this browser.{AGAIN}</p>")
        state = query.get("state", "")
        if not state or not hmac.compare_digest(state.encode(), sign_in["state"].encode()):
            return page(400, f"<p>The state does not match this sign-in.{AGAIN}</p>")
        code = query.get("code")
        if not code:
            error = html.escape(query.get("error", "no code"))
            return page(400, f"<p>BEAM did not sign you in: {error}.{AGAIN}</p>")
        tokens, reason = token(
            {
                "grant_type": "authorization_code",
                "code": code,
                "redirect_uri": redirect_uri,
                "code_verifier": sign_in["verifier"],
            }
        )
        if not tokens:
            return page(502, f"<p>Signing in failed: {html.escape(reason)}.{AGAIN}</p>")
        return {"status": 303, "location": "/", "cookie": open_session(signed_in(tokens))}

    def refresh(session):
        with lock:
            refresh_token = session["tokens"]["refresh"] if session and "tokens" in session else None
        if not refresh_token:
            return {"status": 303, "location": "/"}
        # Each refresh returns a new refresh token: keep it and drop the old one.
        tokens, reason = token({"grant_type": "refresh_token", "refresh_token": refresh_token})
        with lock:
            if tokens:
                session.update(signed_in(tokens))
                return {"status": 303, "location": "/"}
            # invalid_grant: the authorization has ended. Any other failure keeps the tokens for another try.
            if reason == "invalid_grant":
                session.pop("tokens", None)
        return page(502, f"<p>Refreshing failed: {html.escape(reason)}.{AGAIN}</p>")

    def handle(method, path, query, session_id):
        with lock:
            session = sessions.get(session_id)
        route = f"{method} {path}"
        if route == "GET /":
            with lock:
                return home(session)
        if route == "GET /login":
            return login(session_id)
        if route == f"GET {callback_path}":
            return callback(session_id, query)
        if route == "POST /refresh":
            return refresh(session)
        if route == "POST /logout":
            with lock:
                sessions.pop(session_id, None)
            return {"status": 303, "location": "/", "cookie": f"{COOKIE}=; Max-Age=0; {FLAGS}"}
        if path in (*ROUTES, callback_path):
            return page(405, "<p>Method not allowed.</p>")
        return page(404, "<p>Not found.</p>")

    return handle
