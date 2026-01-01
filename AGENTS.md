# Instructions for coding assistants

This repository is a small web server that signs a BEAM user in with OAuth and PKCE, in four
languages, one per folder: `js/`, `python/`, `go/` and `csharp/`. Each folder has its own tests.

## Commands

Run these from the language's folder.

- JavaScript: test with `node --test`; start with `node main.mjs`.
- Python: test with `python -m unittest discover -s test`; start with `python main.py`.
- Go: test with `go test ./...`; start with `go run .`.
- C#: test with `dotnet run --project test/Tests.csproj`; start with `dotnet run`.

Every version needs `BEAM_CLIENT_ID` and `BEAM_CLIENT_SECRET` in the environment to run. The tests
do not.

## Rules

- Keep secrets in the environment. Never write a real client secret, token or verifier into code,
  tests, logs, error messages, pages, URLs, cookies or commits.
- Keep the PKCE verifier, the `state` and the tokens on the server. The browser holds only the
  random session id, in a cookie that stays `HttpOnly`, `Secure` and `SameSite=Lax`.
- Use `S256` only. Make a new verifier and a new `state` for every sign-in.
- At the redirect, take the sign-in out of its session before any other check, so a `state` works
  once. Refuse a missing or different `state` before you look at `code` or `error`, and compare it
  in constant time.
- Send the exact redirect URI from the sign-in to the token endpoint. Never build it from the
  request.
- Keep the new refresh token from every refresh and drop the old one.
- Bind to `127.0.0.1` unless the user asks otherwise.
- Never skip or weaken a check, not even for a test. Tests talk to their own stand-in for BEAM's
  token endpoint instead.
- Keep every version working the same way, and change their tests with them.
- Add no dependency. If one becomes unavoidable, list it and its license in `THIRD-PARTY.md`.

## Docs

- This sample's guide: https://developers.beamstream.gg/docs/guides/oauth-pkce-server
- OAuth and PKCE: https://developers.beamstream.gg/docs/reference/auth/oauth
- Scopes: https://developers.beamstream.gg/docs/reference/scopes
