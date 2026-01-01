import { createHash, randomBytes } from 'node:crypto'

// 32 random bytes as base64url: 43 characters. Used for the code_verifier, the state and the session id.
export const randomValue = () => randomBytes(32).toString('base64url')

// The S256 code_challenge, the only method BEAM accepts: BASE64URL(SHA256(code_verifier)).
export const challengeOf = (verifier) =>
  createHash('sha256').update(verifier, 'ascii').digest('base64url')
