import { createServer } from 'node:http'
import { COOKIE } from './app.mjs'

export const REQUEST_SECONDS = 10

const sessionIdOf = (header = '') =>
  header
    .split(';')
    .map((part) => part.trim().split('='))
    .find(([name]) => name === COOKIE)?.[1] ?? ''

// Serves handle(request) with node:http, handling requests concurrently. Resolves to { port, close }.
export async function serve(handle, { host, port }) {
  const server = createServer(
    { connectionsCheckingInterval: 1000 },
    async (req, res) => {
      let answer
      try {
        const url = new URL(req.url, 'http://127.0.0.1')
        answer = await handle({
          method: req.method,
          path: url.pathname,
          query: url.searchParams,
          sessionId: sessionIdOf(req.headers.cookie),
        })
      } catch {
        answer = { status: 500, html: '<p>Something went wrong.</p>' }
      }
      const headers = {
        'cache-control': 'no-store',
        'referrer-policy': 'no-referrer',
      }
      if (answer.location) headers.location = answer.location
      if (answer.cookie) headers['set-cookie'] = answer.cookie
      if (answer.html) headers['content-type'] = 'text/html; charset=utf-8'
      res.writeHead(answer.status, headers)
      res.end(
        answer.html &&
          `<!doctype html><meta charset="utf-8"><title>BEAM sign-in</title>${answer.html}`,
      )
    },
  )
  // The whole request, headers and body, must arrive within REQUEST_SECONDS.
  server.requestTimeout = REQUEST_SECONDS * 1000
  server.headersTimeout = REQUEST_SECONDS * 1000
  await new Promise((resolve) => server.listen(port, host, resolve))
  return {
    port: server.address().port,
    close: () => {
      server.closeAllConnections()
      server.close()
    },
  }
}
