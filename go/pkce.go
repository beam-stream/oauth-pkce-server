package main

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
)

// randomValue returns 32 random bytes as base64url: 43 characters. Used for the code_verifier, the state and the
// session id.
func randomValue() string {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

// challengeOf returns the S256 code_challenge, the only method BEAM accepts: BASE64URL(SHA256(code_verifier)).
func challengeOf(verifier string) string {
	sum := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}
