import json
import threading
import urllib.error
import urllib.parse
import urllib.request


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None


_opener = urllib.request.build_opener(_NoRedirect)


# Posts a form to the token endpoint. Returns (tokens, None) or (None, reason): the OAuth error code, the HTTP
# status, "no answer" or "unexpected answer". The form holds the client secret, so nothing here is logged.
def post_token(url, fields, seconds):
    # urlopen's timeout applies to each socket read, so a slow trickle never trips it; the join's timeout is the
    # deadline for the whole request.
    answer = []
    worker = threading.Thread(target=lambda: answer.append(_post_token(url, fields, seconds)), daemon=True)
    worker.start()
    worker.join(seconds)
    return answer[0] if answer else (None, "no answer")


def _post_token(url, fields, seconds):
    request = urllib.request.Request(
        url,
        data=urllib.parse.urlencode(fields).encode("ascii"),
        headers={"Accept": "application/json"},
        method="POST",
    )
    try:
        try:
            res = _opener.open(request, timeout=seconds)
        except urllib.error.HTTPError as error:
            res = error
        with res:
            status, raw = res.getcode(), res.read()
    except Exception:
        return None, "no answer"
    try:
        body = json.loads(raw)
    except ValueError:
        body = None
    if not isinstance(body, dict):
        body = {}
    if status != 200:
        error = body.get("error")
        return None, error if isinstance(error, str) else f"HTTP {status}"
    access, refresh, expires_in = body.get("access_token"), body.get("refresh_token"), body.get("expires_in")
    if not (isinstance(access, str) and isinstance(refresh, str) and type(expires_in) is int):
        return None, "unexpected answer"
    scope = body.get("scope")
    return {
        "access": access,
        "refresh": refresh,
        "expires_in": expires_in,
        "scope": scope if isinstance(scope, str) else "",
    }, None
