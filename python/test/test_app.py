import base64
import hashlib
import http.client
import json
import os
import re
import subprocess
import sys
import threading
import time
import unittest
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from app import MAX_SESSIONS, SIGN_IN_SECONDS, TOKEN_SECONDS, config, make_app  # noqa: E402
from pkce import challenge_of, random_value  # noqa: E402
from server import make_server  # noqa: E402

CLIENT_ID = "app_48201771"
CLIENT_SECRET = "beam_cs_not_a_real_secret"
REDIRECT_URI = "http://localhost:8080/callback"
UNRESERVED = re.compile(r"^[A-Za-z0-9\-._~]{43,128}$")


def s256(verifier):
    digest = hashlib.sha256(verifier.encode()).digest()
    return base64.urlsafe_b64encode(digest).rstrip(b"=").decode()


# A stand-in for BEAM's token endpoint: codes work once, each refresh token works once.
class FakeBeam:
    def __init__(self):
        self.forms, self.codes, self.live, self.mode, self.next, self.gets = [], {}, set(), "ok", 1, 0
        fake = self

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):
                raw = self.rfile.read(int(self.headers["Content-Length"])).decode()
                form = dict(urllib.parse.parse_qsl(raw))
                fake.forms.append(form)
                if fake.mode == "redirect":
                    self.send_response(302)
                    self.send_header("Location", "/elsewhere")
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                if fake.mode == "trickle":
                    self.send_response(200)
                    self.end_headers()
                    for _ in range(8):
                        self.wfile.write(b" ")
                        self.wfile.flush()
                        time.sleep(0.4)
                    self.wfile.write(json.dumps(fake.pair()).encode())
                    return
                status, body = fake.answer(form)
                data = json.dumps(body).encode()
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                try:
                    self.wfile.write(data)
                except OSError:
                    pass

            def do_GET(self):
                fake.gets += 1
                data = json.dumps(fake.pair()).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def log_message(self, format, *args):
                pass

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.token_url = f"http://127.0.0.1:{self.server.server_address[1]}/oauth/token"

    def pair(self):
        n = self.next
        self.next += 1
        self.live.add(f"beam_rt_{n}")
        return {
            "access_token": f"beam_at_{n}",
            "token_type": "Bearer",
            "expires_in": 3600,
            "refresh_token": f"beam_rt_{n}",
            "scope": "channel:read",
        }

    def answer(self, form):
        if self.mode == "slow":
            time.sleep(3)
        if self.mode == "down":
            return 500, {}
        if self.mode == "malformed":
            return 200, {"token_type": "Bearer"}
        if form.get("client_id") != CLIENT_ID or form.get("client_secret") != CLIENT_SECRET:
            return 401, {"error": "invalid_client"}
        if form.get("grant_type") == "authorization_code":
            code = self.codes.pop(form.get("code"), None)
            fine = (
                code
                and code["redirect_uri"] == form.get("redirect_uri")
                and s256(form.get("code_verifier", "")) == code["challenge"]
            )
            return (200, self.pair()) if fine else (400, {"error": "invalid_grant"})
        if form.get("grant_type") == "refresh_token":
            if form.get("refresh_token") in self.live:
                self.live.discard(form["refresh_token"])
                return 200, self.pair()
            return 400, {"error": "invalid_grant"}
        return 400, {"error": "unsupported_grant_type"}

    def close(self):
        self.server.shutdown()
        self.server.server_close()


class AppTest(unittest.TestCase):
    def setUp(self, token_seconds=TOKEN_SECONDS, redirect_uri=REDIRECT_URI):
        self.fake = FakeBeam()
        self.clock = 1_800_000_000
        self.callback_path = urllib.parse.urlsplit(redirect_uri).path
        handle = make_app(
            CLIENT_ID,
            CLIENT_SECRET,
            redirect_uri,
            "channel:read",
            token_url=self.fake.token_url,
            token_seconds=token_seconds,
            now=lambda: self.clock,
        )
        self.server = make_server(("127.0.0.1", 0), handle)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.seen = []

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.fake.close()

    def get(self, path, cookie="", method="GET"):
        connection = http.client.HTTPConnection("127.0.0.1", self.server.server_address[1], timeout=8)
        connection.request(method, path, headers={"Cookie": cookie} if cookie else {})
        res = connection.getresponse()
        set_cookie = res.getheader("Set-Cookie", "")
        answer = {
            "status": res.status,
            "location": res.getheader("Location", ""),
            "set_cookie": set_cookie,
            "cookie": set_cookie.split(";")[0],
            "body": res.read().decode(),
        }
        connection.close()
        self.seen.append(answer)
        return answer

    # Starts a sign-in and registers `code` with the fake for it, as BEAM would issue one after consent.
    def start(self, code="code-1"):
        login = self.get("/login")
        params = dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(login["location"]).query))
        self.fake.codes[code] = {"challenge": params["code_challenge"], "redirect_uri": params["redirect_uri"]}
        return login, params, code

    def finish(self, login, params, code):
        return self.get(f"{self.callback_path}?code={code}&state={params['state']}", login["cookie"])

    def sign_in(self):
        login, params, code = self.start()
        return login, params, self.finish(login, params, code)

    def test_s256_matches_rfc_7636_and_each_verifier_is_new_and_43_to_128_unreserved_characters(self):
        self.assertEqual(
            challenge_of("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"),
            "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
        )
        value = random_value()
        self.assertRegex(value, UNRESERVED)
        self.assertNotEqual(value, random_value())

    def test_sign_in_sends_the_browser_to_beam_with_s256_state_exact_redirect_and_an_httponly_secure_lax_cookie(self):
        login, params, _ = self.start()
        self.assertEqual(login["status"], 302)
        self.assertTrue(login["location"].startswith("https://beamstream.gg/oauth/authorize?"))
        self.assertEqual(
            sorted(params),
            ["client_id", "code_challenge", "code_challenge_method", "redirect_uri", "response_type", "scope", "state"],
        )
        self.assertEqual(params["response_type"], "code")
        self.assertEqual(params["client_id"], CLIENT_ID)
        self.assertEqual(params["redirect_uri"], REDIRECT_URI)
        self.assertEqual(params["scope"], "channel:read")
        self.assertEqual(params["code_challenge_method"], "S256")
        self.assertRegex(params["code_challenge"], r"^[A-Za-z0-9_-]{43}$")
        self.assertRegex(params["state"], UNRESERVED)
        self.assertRegex(
            login["set_cookie"], r"^beam_session=[A-Za-z0-9_-]{43}; Path=/; HttpOnly; Secure; SameSite=Lax$"
        )

    def test_callback_exchanges_the_code_with_the_kept_verifier_and_signs_in_under_a_new_session_id(self):
        login, params, done = self.sign_in()
        self.assertEqual(done["status"], 303)
        self.assertEqual(done["location"], "/")
        self.assertNotEqual(done["cookie"], login["cookie"])
        [form] = self.fake.forms
        self.assertEqual(
            sorted(form), ["client_id", "client_secret", "code", "code_verifier", "grant_type", "redirect_uri"]
        )
        self.assertEqual(form["grant_type"], "authorization_code")
        self.assertEqual(form["redirect_uri"], REDIRECT_URI)
        self.assertEqual(form["client_secret"], CLIENT_SECRET)
        self.assertRegex(form["code_verifier"], UNRESERVED)
        self.assertEqual(s256(form["code_verifier"]), params["code_challenge"])
        home = self.get("/", done["cookie"])
        self.assertIn("Signed in with BEAM. Granted scopes: channel:read.", home["body"])
        self.assertIn("The access token expires at 2027-01-15T09:00:00Z.", home["body"])
        self.assertIn("Sign in with BEAM", self.get("/", login["cookie"])["body"])
        # The verifier, the tokens and the client secret never reach the browser: not in a URL, a cookie or a page.
        for answer in self.seen:
            text = f"{answer['location']} {answer['set_cookie']} {answer['body']}"
            for secret in (form["code_verifier"], "beam_at_", "beam_rt_", CLIENT_SECRET):
                self.assertNotIn(secret, text)

    def test_callback_without_state_is_refused_and_exchanges_nothing(self):
        login, _, code = self.start()
        done = self.get(f"/callback?code={code}", login["cookie"])
        self.assertEqual(done["status"], 400)
        self.assertIn("The state does not match this sign-in.", done["body"])
        self.assertEqual(self.fake.forms, [])

    def test_wrong_state_is_refused_and_the_sign_in_cannot_be_finished_after_it(self):
        login, params, code = self.start()
        wrong = self.get(f"/callback?code={code}&state={random_value()}", login["cookie"])
        self.assertEqual(wrong["status"], 400)
        self.assertIn("The state does not match this sign-in.", wrong["body"])
        right = self.finish(login, params, code)
        self.assertEqual(right["status"], 400)
        self.assertIn("No sign-in is waiting in this browser.", right["body"])
        self.assertEqual(self.fake.forms, [])

    def test_a_state_works_once(self):
        login, params, _ = self.sign_in()
        again = self.finish(login, params, "code-1")
        self.assertEqual(again["status"], 400)
        self.assertIn("No sign-in is waiting in this browser.", again["body"])
        self.assertEqual(len(self.fake.forms), 1)

    def test_a_code_beam_has_already_used_fails_the_exchange_and_signs_nobody_in(self):
        self.sign_in()
        login = self.get("/login")
        state = dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(login["location"]).query))["state"]
        done = self.get(f"/callback?code=code-1&state={state}", login["cookie"])
        self.assertEqual(done["status"], 502)
        self.assertIn("Signing in failed: invalid_grant.", done["body"])
        self.assertEqual(done["set_cookie"], "")
        self.assertEqual(len(self.fake.forms), 2)

    def test_callback_with_no_session_cookie_or_more_than_600_seconds_after_sign_in_began_is_refused(self):
        self.assertEqual(SIGN_IN_SECONDS, 600)
        login, params, code = self.start()
        bare = self.get(f"/callback?code={code}&state={params['state']}")
        self.assertEqual(bare["status"], 400)
        self.assertIn("No sign-in is waiting in this browser.", bare["body"])
        fresh = self.start()
        self.clock += 600
        self.assertEqual(self.finish(*fresh)["status"], 303)
        late = self.start("code-2")
        self.clock += 601
        self.assertEqual(self.finish(*late)["status"], 400)
        self.assertEqual(len(self.fake.forms), 1)

    def test_an_error_from_beam_is_shown_by_its_code_once_the_state_matches(self):
        login, params, _ = self.start()
        done = self.get(f"/callback?error=access_denied&error_description=x&state={params['state']}", login["cookie"])
        self.assertEqual(done["status"], 400)
        self.assertIn("BEAM did not sign you in: access_denied.", done["body"])
        self.assertEqual(self.fake.forms, [])

    def test_refresh_sends_the_refresh_token_with_the_client_secret_and_keeps_the_new_one(self):
        _, _, done = self.sign_in()
        self.clock += 1800
        for expected in ("beam_rt_1", "beam_rt_2"):
            res = self.get("/refresh", done["cookie"], "POST")
            self.assertEqual(res["status"], 303)
            form = self.fake.forms[-1]
            self.assertEqual(form["grant_type"], "refresh_token")
            self.assertEqual(form["refresh_token"], expected)
            self.assertEqual(form["client_secret"], CLIENT_SECRET)
        self.assertIn("The access token expires at 2027-01-15T09:30:00Z.", self.get("/", done["cookie"])["body"])

    def test_invalid_grant_on_refresh_signs_out_and_a_failed_answer_keeps_the_tokens(self):
        _, _, done = self.sign_in()
        self.fake.mode = "down"
        down = self.get("/refresh", done["cookie"], "POST")
        self.assertEqual(down["status"], 502)
        self.assertIn("Refreshing failed: HTTP 500.", down["body"])
        self.fake.mode = "ok"
        self.fake.live.clear()
        refused = self.get("/refresh", done["cookie"], "POST")
        self.assertEqual(self.fake.forms[-1]["refresh_token"], "beam_rt_1")
        self.assertEqual(refused["status"], 502)
        self.assertIn("Refreshing failed: invalid_grant.", refused["body"])
        self.assertIn("Sign in with BEAM", self.get("/", done["cookie"])["body"])

    def test_the_token_request_gives_up_after_its_timeout_10_seconds_as_shipped(self):
        self.assertEqual(TOKEN_SECONDS, 10)
        self.tearDown()
        self.setUp(token_seconds=1)
        self.fake.mode = "slow"
        begun = time.monotonic()
        done = self.finish(*self.start())
        self.assertEqual(done["status"], 502)
        self.assertIn("Signing in failed: no answer.", done["body"])
        self.assertLess(time.monotonic() - begun, 2.5)
        self.fake.mode = "trickle"
        begun = time.monotonic()
        done = self.finish(*self.start())
        self.assertIn("Signing in failed: no answer.", done["body"])
        self.assertLess(time.monotonic() - begun, 2.5)

    def test_the_callback_is_answered_on_the_path_of_the_configured_redirect_uri(self):
        redirect_uri = "http://localhost:8080/auth/done"
        self.tearDown()
        self.setUp(redirect_uri=redirect_uri)
        _, params, done = self.sign_in()
        self.assertEqual(params["redirect_uri"], redirect_uri)
        self.assertEqual(done["status"], 303)
        self.assertEqual(self.fake.forms[0]["redirect_uri"], redirect_uri)
        self.assertEqual(self.get("/callback")["status"], 404)

    def test_a_redirect_uri_on_one_of_the_servers_own_paths_is_refused_at_start(self):
        for path in ("", "/", "/login", "/refresh", "/logout"):
            with self.assertRaises(ValueError) as refused:
                make_app(CLIENT_ID, CLIENT_SECRET, f"http://localhost:8080{path}", "channel:read")
            self.assertEqual(str(refused.exception), "BEAM_REDIRECT_URI needs a path of its own, such as /callback.")

    def test_a_200_from_beam_without_the_tokens_fails_the_exchange_with_unexpected_answer(self):
        self.fake.mode = "malformed"
        _, _, done = self.sign_in()
        self.assertEqual(done["status"], 502)
        self.assertIn("Signing in failed: unexpected answer.", done["body"])
        self.assertEqual(done["set_cookie"], "")

    def test_the_token_request_does_not_follow_a_redirect(self):
        self.fake.mode = "redirect"
        _, _, done = self.sign_in()
        self.assertEqual(done["status"], 502)
        self.assertIn("Signing in failed: HTTP 302.", done["body"])
        self.assertEqual(self.fake.gets, 0)

    def test_at_most_1000_sessions_are_kept_the_oldest_dropped_first(self):
        self.assertEqual(MAX_SESSIONS, 1000)
        first = self.start()
        for _ in range(MAX_SESSIONS - 1):
            self.get("/login")
        self.assertEqual(self.finish(*first)["status"], 303)
        oldest = self.start("code-2")
        for _ in range(MAX_SESSIONS):
            self.get("/login")
        self.assertEqual(self.finish(*oldest)["status"], 400)
        self.assertEqual(len(self.fake.forms), 1)

    def test_sign_out_ends_the_session_and_clears_the_cookie(self):
        _, _, done = self.sign_in()
        out = self.get("/logout", done["cookie"], "POST")
        self.assertEqual(out["status"], 303)
        self.assertEqual(out["set_cookie"], "beam_session=; Max-Age=0; Path=/; HttpOnly; Secure; SameSite=Lax")
        self.assertIn("Sign in with BEAM", self.get("/", done["cookie"])["body"])

    def test_an_unknown_path_gets_404_and_a_wrong_method_405(self):
        self.assertEqual(self.get("/nothing")["status"], 404)
        self.assertEqual(self.get("/refresh")["status"], 405)
        self.assertEqual(self.get("/login", "", "POST")["status"], 405)


class MainTest(unittest.TestCase):
    def test_the_defaults_are_127_0_0_1_8080_channel_read_and_callback(self):
        self.assertEqual(
            config({}),
            {
                "client_id": None,
                "client_secret": None,
                "redirect_uri": REDIRECT_URI,
                "scopes": "channel:read",
                "host": "127.0.0.1",
                "port": 8080,
            },
        )

    def run_main(self, **env):
        clean = {k: v for k, v in os.environ.items() if not k.startswith("BEAM_") and k != "HOST"}
        return subprocess.Popen(
            [sys.executable, "main.py"],
            cwd=ROOT,
            env={**clean, "PORT": "0", "PYTHONDONTWRITEBYTECODE": "1", **env},
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
        )

    def test_main_stops_at_start_without_the_client_id_and_secret(self):
        child = self.run_main(BEAM_CLIENT_ID=CLIENT_ID)
        output, _ = child.communicate(timeout=10)
        self.assertEqual(child.returncode, 1)
        self.assertEqual(output.strip(), "Set BEAM_CLIENT_ID and BEAM_CLIENT_SECRET.")

    def test_main_defaults_to_127_0_0_1_channel_read_and_callback_and_never_prints_the_client_secret(self):
        child = self.run_main(BEAM_CLIENT_ID=CLIENT_ID, BEAM_CLIENT_SECRET=CLIENT_SECRET)
        try:
            line = child.stdout.readline()
            host, port = re.fullmatch(r"Listening on (\S+):(\d+)\n", line).groups()
            self.assertEqual(host, "127.0.0.1")
            connection = http.client.HTTPConnection("127.0.0.1", int(port), timeout=8)
            connection.request("GET", "/login")
            res = connection.getresponse()
            self.assertEqual(res.status, 302)
            params = dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(res.getheader("Location")).query))
            self.assertEqual(params["scope"], "channel:read")
            self.assertEqual(params["redirect_uri"], REDIRECT_URI)
            connection.close()
        finally:
            child.kill()
        output = line + child.communicate(timeout=10)[0]
        self.assertNotIn(CLIENT_SECRET, output)


if __name__ == "__main__":
    unittest.main()
