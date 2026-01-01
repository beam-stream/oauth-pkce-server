// Posts a form to the token endpoint. Resolves to { tokens } or { reason }: the OAuth error code, the HTTP
// status, "no answer" or "unexpected answer". The form holds the client secret, so nothing here is logged.
export async function postToken(url, fields, seconds) {
  let res
  let body = null
  try {
    res = await fetch(url, {
      method: 'POST',
      headers: { accept: 'application/json' },
      body: new URLSearchParams(fields),
      redirect: 'manual',
      signal: AbortSignal.timeout(seconds * 1000),
    })
    body = await res.json()
  } catch (error) {
    if (!(error instanceof SyntaxError)) return { reason: 'no answer' }
  }
  if (!res.ok)
    return {
      reason:
        typeof body?.error === 'string' ? body.error : `HTTP ${res.status}`,
    }
  const fine =
    typeof body?.access_token === 'string' &&
    typeof body.refresh_token === 'string' &&
    Number.isInteger(body.expires_in)
  if (!fine) return { reason: 'unexpected answer' }
  return {
    tokens: {
      access: body.access_token,
      refresh: body.refresh_token,
      expiresIn: body.expires_in,
      scope: typeof body.scope === 'string' ? body.scope : '',
    },
  }
}
