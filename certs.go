package keycloak

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
)

// Cert is a public key advertised by Keycloak's JWKS endpoint and used to
// verify JWT signatures.
type Cert struct {
	KID     string   `json:"kid"`
	KTY     string   `json:"kty"`
	ALG     string   `json:"alg"`
	Use     string   `json:"use"`
	N       string   `json:"n"`
	E       string   `json:"e"`
	X5C     []string `json:"x5c"`
	X5T     string   `json:"x5t"`
	X5TS256 string   `json:"x5t#S256"`
}

// ListCerts returns the realm's public certificates from the JWKS
// endpoint. The endpoint is unauthenticated.
func (c *Client) ListCerts(ctx context.Context) ([]*Cert, error) {
	res, err := c.do(ctx, requestSpec{
		method:     http.MethodGet,
		endpoint:       pathCerts,
		pathParams: map[string]string{paramRealm: c.realm},
	})
	if err != nil {
		return nil, err
	}
	var resp struct {
		Keys []*Cert `json:"keys"`
	}
	if err := json.Unmarshal(res.body, &resp); err != nil {
		return nil, fmt.Errorf("decode response: %w", err)
	}
	return resp.Keys, nil
}
