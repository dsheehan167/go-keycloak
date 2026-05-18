package keycloak

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"

	"go.uber.org/zap"
)

// requestSpec describes a single HTTP call to Keycloak. It is internal —
// callers use the service methods above instead.
type requestSpec struct {
	method      string
	endpoint    string            // path template, e.g. pathToken
	pathParams  map[string]string // values substituted into endpoint's placeholders
	query       url.Values        // optional query string
	contentType string            // sent if body is non-nil
	body        []byte            // request body
}

// httpResult bundles a response body with its headers for callers that
// need both (e.g. Location header from a 201 Created).
type httpResult struct {
	body    []byte
	headers http.Header
}

// do executes a request and returns the response body and headers. A
// non-2xx response is converted into a *Error.
func (c *Client) do(ctx context.Context, spec requestSpec) (*httpResult, error) {
	endpoint, err := buildEndpoint(spec.endpoint, spec.pathParams, spec.query)
	if err != nil {
		return nil, fmt.Errorf("build endpoint: %w", err)
	}
	uri := c.baseURL + endpoint

	var reader io.Reader
	if len(spec.body) > 0 {
		reader = bytes.NewReader(spec.body)
	}
	req, err := http.NewRequestWithContext(ctx, spec.method, uri, reader)
	if err != nil {
		return nil, fmt.Errorf("build request: %w", err)
	}
	if spec.contentType != "" {
		req.Header.Set("Content-Type", spec.contentType)
	}
	req.Header.Set("Accept", contentTypeJSON)
	if tok := c.AccessToken(); tok != "" {
		req.Header.Set("Authorization", "Bearer "+tok)
	}

	c.logger.Debug("keycloak request",
		zap.String("method", spec.method),
		zap.String("url", uri),
	)

	res, err := c.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("do request: %w", err)
	}
	defer res.Body.Close()

	body, err := io.ReadAll(res.Body)
	if err != nil {
		return nil, fmt.Errorf("read response: %w", err)
	}

	c.logger.Debug("keycloak response",
		zap.Int("status", res.StatusCode),
		zap.Int("bytes", len(body)),
	)

	if res.StatusCode >= http.StatusOK && res.StatusCode < http.StatusMultipleChoices {
		return &httpResult{body: body, headers: res.Header}, nil
	}
	return nil, parseError(res.StatusCode, body)
}

// ErrNoAccessToken is returned by admin methods when no bearer token has
// been installed on the client. Callers may match it with errors.Is to
// trigger a refresh flow:
//
//	if errors.Is(err, keycloak.ErrNoAccessToken) {
//	    tok, _ := c.GetToken(ctx, req)
//	    c.SetAccessToken(tok.AccessToken)
//	    // retry
//	}
var ErrNoAccessToken = errors.New("no access token set; call GetToken and SetAccessToken first")

// requireAuth returns ErrNoAccessToken when no bearer token is set. Most
// admin endpoints need authentication; the OIDC certs endpoint does not.
func (c *Client) requireAuth() error {
	if c.AccessToken() == "" {
		return ErrNoAccessToken
	}
	return nil
}

// parseError converts a non-2xx response into a *Error. The legacy client
// dropped error_description, swallowed unparseable bodies, and lost the
// status code — those are all preserved here.
func parseError(status int, body []byte) error {
	e := &Error{StatusCode: status, Body: body}

	var payload struct {
		Error            string `json:"error"`
		ErrorMessage     string `json:"errorMessage"`
		ErrorDescription string `json:"error_description"`
	}
	_ = json.Unmarshal(body, &payload) // best-effort
	e.Code = payload.Error
	switch {
	case payload.ErrorMessage != "":
		e.Message = payload.ErrorMessage
	case payload.ErrorDescription != "":
		e.Message = payload.ErrorDescription
	}
	return e
}
