import assert from 'node:assert/strict'
import { spawn } from 'node:child_process'
import { createHash } from 'node:crypto'
import { once } from 'node:events'
import { createServer } from 'node:http'
import { test } from 'node:test'
import {
  config,
  createApp,
  MAX_SESSIONS,
  SIGN_IN_SECONDS,
  TOKEN_SECONDS,
} from '../app.mjs'
import { challengeOf, randomValue } from '../pkce.mjs'
import { serve } from '../serve.mjs'

const CLIENT_ID = 'app_48201771'
const CLIENT_SECRET = 'beam_cs_not_a_real_secret'
const REDIRECT_URI = 'http://localhost:8080/callback'
const UNRESERVED = /^[A-Za-z0-9\-._~]{43,128}$/
const s256 = (v) => createHash('sha256').update(v).digest('base64url')

// A stand-in for BEAM's token endpoint: codes work once, each refresh token works once.
async function fakeBeam() {
  const fake = {
    forms: [],
    codes: new Map(),
    live: new Set(),
    mode: 'ok',
    gets: 0,
  }
  let next = 1
  const pair = () => {
    const n = next++
    fake.live.add(`beam_rt_${n}`)
    return {
      access_token: `beam_at_${n}`,
      token_type: 'Bearer',
      expires_in: 3600,
      refresh_token: `beam_rt_${n}`,
      scope: 'channel:read',
    }
  }
  const server = createServer(async (req, res) => {
    if (req.method === 'GET') {
      fake.gets++
      return res.end(JSON.stringify(pair()))
    }
    let raw = ''
    for await (const chunk of req) raw += chunk
    const form = Object.fromEntries(new URLSearchParams(raw))
    fake.forms.push(form)
    const reply = (status, body) =>
      res
        .writeHead(status, { 'content-type': 'application/json' })
        .end(JSON.stringify(body))
    if (fake.mode === 'redirect')
      return res.writeHead(302, { location: '/elsewhere' }).end()
    if (fake.mode === 'trickle') {
      res.writeHead(200, { 'content-type': 'application/json' })
      for (let i = 0; i < 8; i++) {
        if (!res.write(' ') && res.destroyed) return
        await new Promise((r) => setTimeout(r, 400))
      }
      return res.end(JSON.stringify(pair()))
    }
    if (fake.mode === 'slow') await new Promise((r) => setTimeout(r, 3000))
    if (fake.mode === 'down') return reply(500, {})
    if (fake.mode === 'malformed') return reply(200, { token_type: 'Bearer' })
    if (form.client_id !== CLIENT_ID || form.client_secret !== CLIENT_SECRET)
      return reply(401, { error: 'invalid_client' })
    if (form.grant_type === 'authorization_code') {
      const code = fake.codes.get(form.code)
      fake.codes.delete(form.code)
      const fine =
        code &&
        code.redirectUri === form.redirect_uri &&
        s256(form.code_verifier ?? '') === code.challenge
      return fine ? reply(200, pair()) : reply(400, { error: 'invalid_grant' })
    }
    if (form.grant_type === 'refresh_token')
      return fake.live.delete(form.refresh_token)
        ? reply(200, pair())
        : reply(400, { error: 'invalid_grant' })
    reply(400, { error: 'unsupported_grant_type' })
  })
  await new Promise((r) => server.listen(0, '127.0.0.1', r))
  fake.tokenUrl = `http://127.0.0.1:${server.address().port}/oauth/token`
  fake.close = () => {
    server.closeAllConnections()
    server.close()
  }
  return fake
}

async function withApp(options, run) {
  const fake = await fakeBeam()
  const clock = { now: 1_800_000_000 }
  const redirectUri = options.redirectUri ?? REDIRECT_URI
  const callbackPath = new URL(redirectUri).pathname
  const app = createApp({
    clientId: CLIENT_ID,
    clientSecret: CLIENT_SECRET,
    redirectUri,
    scopes: 'channel:read',
    tokenUrl: fake.tokenUrl,
    tokenSeconds: options.tokenSeconds ?? TOKEN_SECONDS,
    now: () => clock.now,
  })
  const server = await serve(app, { host: '127.0.0.1', port: 0 })
  const base = `http://127.0.0.1:${server.port}`
  const seen = []
  const get = async (path, cookie, method = 'GET') => {
    const res = await fetch(base + path, {
      method,
      headers: cookie ? { cookie } : {},
      redirect: 'manual',
      signal: AbortSignal.timeout(8000),
    })
    const answer = {
      status: res.status,
      location: res.headers.get('location') ?? '',
      setCookie: res.headers.get('set-cookie') ?? '',
      body: await res.text(),
    }
    answer.cookie = answer.setCookie.split(';')[0]
    seen.push(answer)
    return answer
  }
  // Starts a sign-in and registers `code` with the fake for it, as BEAM would issue one after consent.
  const start = async (code = 'code-1') => {
    const login = await get('/login')
    const params = new URL(login.location).searchParams
    fake.codes.set(code, {
      challenge: params.get('code_challenge'),
      redirectUri: params.get('redirect_uri'),
    })
    return { login, params, code }
  }
  const signIn = async () => {
    const { login, params, code } = await start()
    const done = await get(
      `${callbackPath}?code=${code}&state=${params.get('state')}`,
      login.cookie,
    )
    return { login, params, done }
  }
  try {
    await run({ fake, clock, get, start, signIn, seen })
  } finally {
    server.close()
    fake.close()
  }
}

test('the S256 challenge matches the example in RFC 7636, and each verifier is new and 43 to 128 unreserved characters', () => {
  assert.equal(
    challengeOf('dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk'),
    'E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM',
  )
  const a = randomValue()
  assert.match(a, UNRESERVED)
  assert.notEqual(a, randomValue())
})

test('sign-in sends the browser to BEAM with an S256 challenge, a state and the exact redirect URI, and sets an HttpOnly, Secure, SameSite=Lax cookie', async () => {
  await withApp({}, async ({ start }) => {
    const { login, params } = await start()
    assert.equal(login.status, 302)
    assert.ok(
      login.location.startsWith('https://beamstream.gg/oauth/authorize?'),
    )
    assert.equal(params.get('response_type'), 'code')
    assert.equal(params.get('client_id'), CLIENT_ID)
    assert.equal(params.get('redirect_uri'), REDIRECT_URI)
    assert.equal(params.get('scope'), 'channel:read')
    assert.equal(params.get('code_challenge_method'), 'S256')
    assert.match(params.get('code_challenge'), /^[A-Za-z0-9_-]{43}$/)
    assert.match(params.get('state'), UNRESERVED)
    assert.match(
      login.setCookie,
      /^beam_session=[A-Za-z0-9_-]{43}; Path=\/; HttpOnly; Secure; SameSite=Lax$/,
    )
  })
})

test('the callback exchanges the code with the kept verifier, the exact redirect URI and the client secret, and signs in under a new session id', async () => {
  await withApp({}, async ({ fake, get, signIn, seen }) => {
    const { login, params, done } = await signIn()
    assert.equal(done.status, 303)
    assert.equal(done.location, '/')
    assert.notEqual(done.cookie, login.cookie)
    const [form] = fake.forms
    assert.deepEqual(Object.keys(form).sort(), [
      'client_id',
      'client_secret',
      'code',
      'code_verifier',
      'grant_type',
      'redirect_uri',
    ])
    assert.equal(form.grant_type, 'authorization_code')
    assert.equal(form.redirect_uri, REDIRECT_URI)
    assert.equal(form.client_secret, CLIENT_SECRET)
    assert.match(form.code_verifier, UNRESERVED)
    assert.equal(s256(form.code_verifier), params.get('code_challenge'))
    const home = await get('/', done.cookie)
    assert.match(
      home.body,
      /Signed in with BEAM\. Granted scopes: channel:read\./,
    )
    assert.match(
      home.body,
      /The access token expires at 2027-01-15T09:00:00Z\./,
    )
    assert.match((await get('/', login.cookie)).body, /Sign in with BEAM/)
    // The verifier, the tokens and the client secret never reach the browser: not in a URL, a cookie or a page.
    for (const answer of seen)
      for (const secret of [
        form.code_verifier,
        'beam_at_',
        'beam_rt_',
        CLIENT_SECRET,
      ])
        assert.ok(
          !`${answer.location} ${answer.setCookie} ${answer.body}`.includes(
            secret,
          ),
        )
  })
})

test('a callback without a state is refused and exchanges nothing', async () => {
  await withApp({}, async ({ fake, get, start }) => {
    const { login, code } = await start()
    const done = await get(`/callback?code=${code}`, login.cookie)
    assert.equal(done.status, 400)
    assert.match(done.body, /The state does not match this sign-in\./)
    assert.equal(fake.forms.length, 0)
  })
})

test('a callback with the wrong state is refused, and that sign-in cannot be finished after it', async () => {
  await withApp({}, async ({ fake, get, start }) => {
    const { login, params, code } = await start()
    const wrong = await get(
      `/callback?code=${code}&state=${randomValue()}`,
      login.cookie,
    )
    assert.equal(wrong.status, 400)
    assert.match(wrong.body, /The state does not match this sign-in\./)
    const right = await get(
      `/callback?code=${code}&state=${params.get('state')}`,
      login.cookie,
    )
    assert.equal(right.status, 400)
    assert.match(right.body, /No sign-in is waiting in this browser\./)
    const other = await start('code-2')
    const odd = await get(
      `/callback?code=code-2&state=${encodeURIComponent('é'.repeat(43))}`,
      other.login.cookie,
    )
    assert.equal(odd.status, 400)
    assert.match(odd.body, /The state does not match this sign-in\./)
    assert.equal(fake.forms.length, 0)
  })
})

test('a state works once: the same callback again is refused without a second exchange', async () => {
  await withApp({}, async ({ fake, get, signIn }) => {
    const { login, params } = await signIn()
    const again = await get(
      `/callback?code=code-1&state=${params.get('state')}`,
      login.cookie,
    )
    assert.equal(again.status, 400)
    assert.match(again.body, /No sign-in is waiting in this browser\./)
    assert.equal(fake.forms.length, 1)
  })
})

test('a code BEAM has already used fails the exchange and signs nobody in', async () => {
  await withApp({}, async ({ fake, get, signIn }) => {
    await signIn()
    const login = await get('/login')
    const state = new URL(login.location).searchParams.get('state')
    const done = await get(`/callback?code=code-1&state=${state}`, login.cookie)
    assert.equal(done.status, 502)
    assert.match(done.body, /Signing in failed: invalid_grant\./)
    assert.equal(done.setCookie, '')
    assert.equal(fake.forms.length, 2)
  })
})

test('a callback with no session cookie, or more than 600 seconds after sign-in began, is refused', async () => {
  assert.equal(SIGN_IN_SECONDS, 600)
  await withApp({}, async ({ clock, fake, get, start }) => {
    const first = await start()
    const state = first.params.get('state')
    const bare = await get(`/callback?code=${first.code}&state=${state}`)
    assert.equal(bare.status, 400)
    assert.match(bare.body, /No sign-in is waiting in this browser\./)
    const fresh = await start()
    clock.now += 600
    const inTime = await get(
      `/callback?code=${fresh.code}&state=${fresh.params.get('state')}`,
      fresh.login.cookie,
    )
    assert.equal(inTime.status, 303)
    const late = await start('code-2')
    clock.now += 601
    const tooLate = await get(
      `/callback?code=${late.code}&state=${late.params.get('state')}`,
      late.login.cookie,
    )
    assert.equal(tooLate.status, 400)
    assert.equal(fake.forms.length, 1)
  })
})

test('an error from BEAM is shown by its code, once the state matches', async () => {
  await withApp({}, async ({ fake, get }) => {
    const login = await get('/login')
    const state = new URL(login.location).searchParams.get('state')
    const done = await get(
      `/callback?error=access_denied&error_description=x&state=${state}`,
      login.cookie,
    )
    assert.equal(done.status, 400)
    assert.match(done.body, /BEAM did not sign you in: access_denied\./)
    assert.equal(fake.forms.length, 0)
  })
})

test('refresh sends the refresh token with the client secret and keeps the new one', async () => {
  await withApp({}, async ({ clock, fake, get, signIn }) => {
    const { done } = await signIn()
    clock.now += 1800
    for (const expected of ['beam_rt_1', 'beam_rt_2']) {
      const res = await get('/refresh', done.cookie, 'POST')
      assert.equal(res.status, 303)
      const form = fake.forms.at(-1)
      assert.equal(form.grant_type, 'refresh_token')
      assert.equal(form.refresh_token, expected)
      assert.equal(form.client_secret, CLIENT_SECRET)
    }
    const home = await get('/', done.cookie)
    assert.match(
      home.body,
      /The access token expires at 2027-01-15T09:30:00Z\./,
    )
  })
})

test('a refresh BEAM refuses with invalid_grant signs out; a refresh that fails with HTTP 500 keeps the tokens', async () => {
  await withApp({}, async ({ fake, get, signIn }) => {
    const { done } = await signIn()
    fake.mode = 'down'
    const down = await get('/refresh', done.cookie, 'POST')
    assert.equal(down.status, 502)
    assert.match(down.body, /Refreshing failed: HTTP 500\./)
    fake.mode = 'ok'
    fake.live.clear()
    const refused = await get('/refresh', done.cookie, 'POST')
    assert.equal(fake.forms.at(-1).refresh_token, 'beam_rt_1')
    assert.equal(refused.status, 502)
    assert.match(refused.body, /Refreshing failed: invalid_grant\./)
    assert.match((await get('/', done.cookie)).body, /Sign in with BEAM/)
  })
})

test('the token request gives up after its timeout, 10 seconds as shipped', async () => {
  assert.equal(TOKEN_SECONDS, 10)
  await withApp({ tokenSeconds: 1 }, async ({ fake, get, start }) => {
    fake.mode = 'slow'
    const { login, params, code } = await start()
    const begun = Date.now()
    const done = await get(
      `/callback?code=${code}&state=${params.get('state')}`,
      login.cookie,
    )
    assert.equal(done.status, 502)
    assert.match(done.body, /Signing in failed: no answer\./)
    assert.ok(Date.now() - begun < 2500)
    fake.mode = 'trickle'
    const again = await start()
    const trickled = Date.now()
    const slow = await get(
      `/callback?code=${again.code}&state=${again.params.get('state')}`,
      again.login.cookie,
    )
    assert.match(slow.body, /Signing in failed: no answer\./)
    assert.ok(Date.now() - trickled < 2500)
  })
})

test('the callback is answered on the path of the configured redirect URI', async () => {
  const redirectUri = 'http://localhost:8080/auth/done'
  await withApp({ redirectUri }, async ({ fake, get, signIn }) => {
    const { params, done } = await signIn()
    assert.equal(params.get('redirect_uri'), redirectUri)
    assert.equal(done.status, 303)
    assert.equal(fake.forms[0].redirect_uri, redirectUri)
    assert.equal((await get('/callback')).status, 404)
  })
})

test("a redirect URI on one of the server's own paths is refused at start", () => {
  for (const path of ['', '/', '/login', '/refresh', '/logout'])
    assert.throws(
      () =>
        createApp({
          clientId: CLIENT_ID,
          clientSecret: CLIENT_SECRET,
          redirectUri: `http://localhost:8080${path}`,
          scopes: 'channel:read',
        }),
      {
        message:
          'BEAM_REDIRECT_URI needs a path of its own, such as /callback.',
      },
    )
})

test('a 200 from BEAM without the tokens fails the exchange with unexpected answer', async () => {
  await withApp({}, async ({ fake, signIn }) => {
    fake.mode = 'malformed'
    const { done } = await signIn()
    assert.equal(done.status, 502)
    assert.match(done.body, /Signing in failed: unexpected answer\./)
    assert.equal(done.setCookie, '')
  })
})

test('the token request does not follow a redirect', async () => {
  await withApp({}, async ({ fake, signIn }) => {
    fake.mode = 'redirect'
    const { done } = await signIn()
    assert.equal(done.status, 502)
    assert.match(done.body, /Signing in failed: HTTP 302\./)
    assert.equal(fake.gets, 0)
  })
})

test('at most 1000 sessions are kept, the oldest dropped first', async () => {
  assert.equal(MAX_SESSIONS, 1000)
  await withApp({}, async ({ fake, get, start }) => {
    const first = await start()
    for (let i = 0; i < MAX_SESSIONS - 1; i++) await get('/login')
    const kept = await get(
      `/callback?code=${first.code}&state=${first.params.get('state')}`,
      first.login.cookie,
    )
    assert.equal(kept.status, 303)
    const oldest = await start('code-2')
    for (let i = 0; i < MAX_SESSIONS; i++) await get('/login')
    const dropped = await get(
      `/callback?code=${oldest.code}&state=${oldest.params.get('state')}`,
      oldest.login.cookie,
    )
    assert.equal(dropped.status, 400)
    assert.equal(fake.forms.length, 1)
  })
})

test('sign out ends the session and clears the cookie', async () => {
  await withApp({}, async ({ get, signIn }) => {
    const { done } = await signIn()
    const out = await get('/logout', done.cookie, 'POST')
    assert.equal(out.status, 303)
    assert.equal(
      out.setCookie,
      'beam_session=; Max-Age=0; Path=/; HttpOnly; Secure; SameSite=Lax',
    )
    assert.match((await get('/', done.cookie)).body, /Sign in with BEAM/)
  })
})

test('an unknown path gets 404 and a wrong method 405', async () => {
  await withApp({}, async ({ get }) => {
    assert.equal((await get('/nothing')).status, 404)
    assert.equal((await get('/refresh')).status, 405)
    assert.equal((await get('/login', '', 'POST')).status, 405)
  })
})

test('the defaults are 127.0.0.1:8080, channel:read and http://localhost:8080/callback', () => {
  assert.deepEqual(config({}), {
    clientId: undefined,
    clientSecret: undefined,
    redirectUri: REDIRECT_URI,
    scopes: 'channel:read',
    host: '127.0.0.1',
    port: 8080,
  })
})

function runMain(env) {
  const clean = Object.fromEntries(
    Object.entries(process.env).filter(
      ([k]) => !k.startsWith('BEAM_') && k !== 'HOST',
    ),
  )
  const child = spawn(process.execPath, ['main.mjs'], {
    cwd: new URL('..', import.meta.url),
    env: { ...clean, PORT: '0', ...env },
  })
  let output = ''
  child.stdout.on('data', (d) => (output += d))
  child.stderr.on('data', (d) => (output += d))
  return { child, output: () => output }
}

test('main.mjs stops at start without the client id and secret', async () => {
  const { child, output } = runMain({ BEAM_CLIENT_ID: CLIENT_ID })
  const [code] = await once(child, 'exit')
  assert.equal(code, 1)
  assert.equal(output().trim(), 'Set BEAM_CLIENT_ID and BEAM_CLIENT_SECRET.')
})

test('main.mjs with the defaults listens on 127.0.0.1, asks for channel:read and uses http://localhost:8080/callback, and never prints the client secret', async () => {
  const { child, output } = runMain({
    BEAM_CLIENT_ID: CLIENT_ID,
    BEAM_CLIENT_SECRET: CLIENT_SECRET,
  })
  try {
    while (!/Listening on \S+:\d+\n/.test(output()))
      await once(child.stdout, 'data')
    const [, host, port] = output().match(/Listening on (\S+):(\d+)/)
    assert.equal(host, '127.0.0.1')
    const login = await fetch(`http://127.0.0.1:${port}/login`, {
      redirect: 'manual',
    })
    assert.equal(login.status, 302)
    const params = new URL(login.headers.get('location')).searchParams
    assert.equal(params.get('scope'), 'channel:read')
    assert.equal(params.get('redirect_uri'), REDIRECT_URI)
    assert.ok(!output().includes(CLIENT_SECRET))
  } finally {
    child.kill()
  }
})
