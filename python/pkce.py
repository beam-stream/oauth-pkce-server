import base64
import hashlib
import secrets


# 32 random bytes as base64url: 43 characters. Used for the code_verifier, the state and the session id.
def random_value():
    return secrets.token_urlsafe(32)


# The S256 code_challenge, the only method BEAM accepts: BASE64URL(SHA256(code_verifier)).
def challenge_of(verifier):
    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    return base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")
