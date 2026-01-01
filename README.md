# BEAM sign-in on your server

A small web server that signs a BEAM user in to your app with OAuth and PKCE, in four languages, each on
the language's built-in web server, with no dependencies. It keeps the PKCE verifier, the `state` and
the tokens on the server, exchanges the code with your client secret, and shows how to refresh the
tokens.

Guide: https://developers.beamstream.gg/docs/guides/oauth-pkce-server

| Folder    | Runs on              | Web server                    |
| --------- | -------------------- | ----------------------------- |
| `js/`     | Node.js 22 or later  | `node:http`                   |
| `python/` | Python 3.12 or later | `http.server`                 |
| `go/`     | Go 1.26 or later     | `net/http`                    |
| `csharp/` | .NET 10              | Kestrel, with minimal hosting |

## What you need

- One of the runtimes above.
- A BEAM app, from https://developers.beamstream.gg, with a client secret.

## Set up

1. On your app's **OAuth client** page, add the redirect URI `http://localhost:8080/callback`, and
   create a client secret (`beam_cs_...`). It is shown only once. With a client secret, every token
   request must send it.
2. Set `BEAM_CLIENT_ID` to your App ID (`app_...`) and `BEAM_CLIENT_SECRET` to the client secret.
   The secret stays in the environment: keep it out of your code and out of git. Without either
   value, the server stops at start with `Set BEAM_CLIENT_ID and BEAM_CLIENT_SECRET.`
3. Start one version, from its folder:
   - JavaScript: `node main.mjs`
   - Python: `python main.py`
   - Go: `go run .`
   - C#: `dotnet run`
4. Open `http://localhost:8080/` and choose **Sign in with BEAM**.

The server listens on `127.0.0.1:8080`. Set `HOST` and `PORT` to change that. Set
`BEAM_REDIRECT_URI` when you serve it at another address, and add the same URI on the **OAuth
client** page: BEAM compares it exactly. The server answers the redirect on that URI's path, and
it does not start if that path is one of its own pages: `/` (also when the URI has no path),
`/login`, `/refresh` or `/logout`. `BEAM_SCOPES` sets the scopes it asks for, separated by
spaces; the default is `channel:read`.

Open the server at `localhost`, not `127.0.0.1`: its cookie is `Secure`, and Chrome, Edge and
Firefox accept a `Secure` cookie over plain `http` only from `localhost`. Safari never sends a `Secure`
cookie over plain `http`, not even to `localhost`, so sign-in fails with "No sign-in is waiting in
this browser." In Safari, and anywhere other than `localhost`, put the server behind `https`: it
speaks only plain `http` itself.

## What it does

- **Sign in** (`/login`) makes a new `code_verifier` (43 random characters), a new `state` and a
  new session for each sign-in, and sends the browser to BEAM's authorize page with the
  `code_challenge` (`S256`, the only method BEAM accepts). The verifier and the `state` stay on the
  server. The browser gets only a random session id, in a cookie that is `HttpOnly`, `Secure` and
  `SameSite=Lax`.
- **The redirect** (`/callback`) takes the sign-in out of the session first, so its `state` works
  once. It refuses, with `400`, a callback with no sign-in waiting in that browser, one more than 10
  minutes old, and one whose `state` is missing or does not match. If BEAM sent an `error`, it shows
  that error code. Otherwise it exchanges the code for tokens with the verifier, the same redirect
  URI and your client secret, and signs you in under a new session id. A failed exchange gets `502` with the reason: the error code BEAM sent (for example `invalid_grant` for a code that was already used), the HTTP status, `no answer` or `unexpected answer`.
- **Refresh the tokens** (`POST /refresh`) sends the refresh token and keeps the new pair BEAM
  returns. If BEAM answers `invalid_grant`, the authorization has ended and you are signed out. On
  any other failure the tokens stay, so you can try again.
- **Sign out** (`POST /logout`) forgets the session and clears the cookie.

The tokens are never in a URL, a cookie, a page or a log, and neither are the verifier and the client secret. Each token request gives up after 10 seconds. The server keeps sessions in memory, so a restart signs everyone out. It keeps at most 1000 and drops the oldest first. Each visit to `/login` starts a session, so anyone who can reach the server can sign everyone out by starting 1000 sign-ins. On a server other people can reach, change the code to give sign-ins in progress their own limit, separate from signed-in sessions.

Use the access token from the server, for example to call the API for the signed-in user's channel.
As shipped, the sample makes no API call: the home page shows only the granted scopes and when the access token expires.

## How long a refresh token lasts

A refresh token lasts 90 days, whether your app is Testing or Live, and each refresh returns a new one.
BEAM's answer gives the seconds that are left in `refresh_token_expires_in`; this sample does not use it.
When the refresh token has expired, BEAM answers a refresh with `invalid_grant`, and the server signs you out.

## Tests

Run each version's tests from its folder:

- JavaScript: `node --test`
- Python: `python -m unittest discover -s test`
- Go: `go test ./...`
- C#: `dotnet run --project test/Tests.csproj`

The tests run the server against a stand-in for BEAM's token endpoint. They need no BEAM app and no
network.

## More

- OAuth and PKCE: https://developers.beamstream.gg/docs/reference/auth/oauth
- Questions and bug reports: open an issue on this repository, or email developers@beamstream.gg.

## License

MIT. See `LICENSE`.
