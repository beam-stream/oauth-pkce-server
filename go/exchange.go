package main

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

type tokens struct {
	access    string
	refresh   string
	expiresIn int
	scope     string
}

// postToken posts a form to the token endpoint. It returns the tokens, or the reason they did not come: the OAuth
// error code, the HTTP status, "no answer" or "unexpected answer". The form holds the client secret, so nothing
// here is logged.
func postToken(tokenURL string, fields url.Values, timeout time.Duration) (*tokens, string) {
	client := &http.Client{
		Timeout:       timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	req, err := http.NewRequest(http.MethodPost, tokenURL, strings.NewReader(fields.Encode()))
	if err != nil {
		return nil, "no answer"
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	res, err := client.Do(req)
	if err != nil {
		return nil, "no answer"
	}
	defer res.Body.Close()
	raw, err := io.ReadAll(res.Body)
	if err != nil {
		return nil, "no answer"
	}
	var body struct {
		Error        *string `json:"error"`
		AccessToken  *string `json:"access_token"`
		RefreshToken *string `json:"refresh_token"`
		ExpiresIn    *int    `json:"expires_in"`
		Scope        *string `json:"scope"`
	}
	decodeErr := json.Unmarshal(raw, &body)
	if res.StatusCode != http.StatusOK {
		if decodeErr == nil && body.Error != nil {
			return nil, *body.Error
		}
		return nil, fmt.Sprintf("HTTP %d", res.StatusCode)
	}
	if decodeErr != nil || body.AccessToken == nil || body.RefreshToken == nil || body.ExpiresIn == nil {
		return nil, "unexpected answer"
	}
	t := &tokens{access: *body.AccessToken, refresh: *body.RefreshToken, expiresIn: *body.ExpiresIn}
	if body.Scope != nil {
		t.scope = *body.Scope
	}
	return t, ""
}
