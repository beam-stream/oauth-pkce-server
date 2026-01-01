import { timingSafeEqual } from 'node:crypto'
import { challengeOf, randomValue } from './pkce.mjs'
import { postToken } from './exchange.mjs'

export const AUTHORIZE_URL = 'https://beamstream.gg/oauth/authorize'
export const TOKEN_URL = 'https://api.beamstream.gg/oauth/token'
export const SIGN_IN_SECONDS = 600
export const TOKEN_SECONDS = 10
export const MAX_SESSIONS = 1000
export const COOKIE = 'beam_session'
const FLAGS = 'Path=/; HttpOnly; Secure; SameSite=Lax'
const ROUTES = ['/', '/login', '/refresh', '/logout']

const escape = (s) =>
  String(s).replace(/[&<>"']/g, (c) => `&#${c.charCodeAt(0)};`)
const page = (status, html) => ({ status, html })
const again = ' <a href="/">Start again</a>.'
const sameText = (a, b) => {
  const [x, y] = [Buffer.from(a), Buffer.from(b)]
  return x.length === y.length && timingSafeEqual(x, y)
}
const utc = (seconds) =>
  new Date(seconds * 1000).toISOString().slice(0, 19) + 'Z'

// The settings main reads from the environment, with the defaults the README gives.
export const config = (env) => ({
  clientId: env.BEAM_CLIENT_ID,
  clientSecret: env.BEAM_CLIENT_SECRET,
  redirectUri: env.BEAM_REDIRECT_URI ?? 'http://localhost:8080/callback',
  scopes: env.BEAM_SCOPES ?? 'channel:read',
  host: env.HOST ?? '127.0.0.1',
  port: Number(env.PORT ?? 8080),
})

// Returns handle(request) => response for the sign-in pages. The verifier, the state and the tokens stay in
// `sessions`, on this server; the browser holds only a random session id in an HttpOnly cookie.
export function createApp({
  clientId,
  clientSecret,
  redirectUri,
  scopes,
  authorizeUrl = AUTHORIZE_URL,
  tokenUrl = TOKEN_URL,
  tokenSeconds = TOKEN_SECONDS,
  now = () => Date.now() / 1000,
}) {
  if (!clientId || !clientSecret)
    throw new Error('Set BEAM_CLIENT_ID and BEAM_CLIENT_SECRET.')
  if (!URL.canParse(redirectUri))
    throw new Error('BEAM_REDIRECT_URI is not a URL.')
  const callbackPath = new URL(redirectUri).pathname
  if (ROUTES.includes(callbackPath))
    throw new Error(
      'BEAM_REDIRECT_URI needs a path of its own, such as /callback.',
    )
  const sessions = new Map()
  const token = (fields) =>
    postToken(
      tokenUrl,
      { ...fields, client_id: clientId, client_secret: clientSecret },
      tokenSeconds,
    )

  // A new session id for each sign-in and again once signed in. Past MAX_SESSIONS, the oldest session is dropped.
  function open(session) {
    const id = randomValue()
    sessions.set(id, session)
    if (sessions.size > MAX_SESSIONS)
      sessions.delete(sessions.keys().next().value)
    return `${COOKIE}=${id}; ${FLAGS}`
  }
  const signedIn = (s) => ({ tokens: s, expiresAt: now() + s.expiresIn })

  function home(session) {
    if (!session?.tokens)
      return page(200, '<p><a href="/login">Sign in with BEAM</a></p>')
    return page(
      200,
      `<p>Signed in with BEAM. Granted scopes: ${escape(session.tokens.scope)}.</p>` +
        `<p>The access token expires at ${utc(session.expiresAt)}.</p>` +
        '<form method="post" action="/refresh"><button>Refresh the tokens</button></form>' +
        '<form method="post" action="/logout"><button>Sign out</button></form>',
    )
  }

  function login(sessionId) {
    sessions.delete(sessionId)
    const state = randomValue()
    const verifier = randomValue()
    const cookie = open({ signIn: { state, verifier, started: now() } })
    const url = new URL(authorizeUrl)
    url.search = new URLSearchParams({
      response_type: 'code',
      client_id: clientId,
      redirect_uri: redirectUri,
      scope: scopes,
      state,
      code_challenge: challengeOf(verifier),
      code_challenge_method: 'S256',
    })
    return { status: 302, location: url.href, cookie }
  }

  async function callback(sessionId, query) {
    // A state works once: the sign-in is taken out of its session before anything else is checked.
    const signIn = sessions.get(sessionId)?.signIn
    if (signIn) sessions.delete(sessionId)
    if (!signIn || now() - signIn.started > SIGN_IN_SECONDS)
      return page(400, `<p>No sign-in is waiting in this browser.${again}</p>`)
    const state = query.get('state')
    if (!state || !sameText(state, signIn.state))
      return page(400, `<p>The state does not match this sign-in.${again}</p>`)
    const code = query.get('code')
    if (!code) {
      const error = escape(query.get('error') ?? 'no code')
      return page(400, `<p>BEAM did not sign you in: ${error}.${again}</p>`)
    }
    const got = await token({
      grant_type: 'authorization_code',
      code,
      redirect_uri: redirectUri,
      code_verifier: signIn.verifier,
    })
    if (!got.tokens)
      return page(
        502,
        `<p>Signing in failed: ${escape(got.reason)}.${again}</p>`,
      )
    return { status: 303, location: '/', cookie: open(signedIn(got.tokens)) }
  }

  async function refresh(session) {
    if (!session?.tokens) return { status: 303, location: '/' }
    // Each refresh returns a new refresh token: keep it and drop the old one.
    const got = await token({
      grant_type: 'refresh_token',
      refresh_token: session.tokens.refresh,
    })
    if (got.tokens) {
      Object.assign(session, signedIn(got.tokens))
      return { status: 303, location: '/' }
    }
    // invalid_grant: the authorization has ended. Any other failure keeps the tokens for another try.
    if (got.reason === 'invalid_grant') delete session.tokens
    return page(502, `<p>Refreshing failed: ${escape(got.reason)}.${again}</p>`)
  }

  return async ({ method, path, query, sessionId }) => {
    const session = sessions.get(sessionId)
    const route = `${method} ${path}`
    if (route === 'GET /') return home(session)
    if (route === 'GET /login') return login(sessionId)
    if (route === `GET ${callbackPath}`) return callback(sessionId, query)
    if (route === 'POST /refresh') return refresh(session)
    if (route === 'POST /logout') {
      sessions.delete(sessionId)
      return {
        status: 303,
        location: '/',
        cookie: `${COOKIE}=; Max-Age=0; ${FLAGS}`,
      }
    }
    return [...ROUTES, callbackPath].includes(path)
      ? page(405, '<p>Method not allowed.</p>')
      : page(404, '<p>Not found.</p>')
  }
}
