import { config, createApp } from './app.mjs'
import { serve } from './serve.mjs'

// The client secret comes from the environment and is never logged.
const settings = config(process.env)
let handle
try {
  handle = createApp(settings)
} catch (error) {
  console.error(error.message)
  process.exit(1)
}
const server = await serve(handle, settings)
console.log(`Listening on ${settings.host}:${server.port}`)
