package keycloak

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
)

// Permission is an entry returned by the UMA permissions endpoint.
type Permission struct {
	Scopes []string `json:"scopes"`
	RSID   string   `json:"rsid"`
	RSName string   `json:"rsname"`
}

// ListPermissions uses the bearer token currently set on the client to
// fetch the set of permissions Keycloak considers valid for the given
// audience.
//
// audience is the client_id of the resource server being inspected.
func (c *Client) ListPermissions(ctx context.Context, audience string) ([]*Permission, error) {
	if err := c.requireAuth(); err != nil {
		return nil, err
	}
	if err := required("audience", audience); err != nil {
		return nil, err
	}

	form := url.Values{
		"grant_type":    {GrantUMA.String()},
		"audience":      {audience},
		"response_mode": {responseModePermissions},
	}

	res, err := c.do(ctx, requestSpec{
		method:      http.MethodPost,
		endpoint:        pathToken,
		pathParams:  map[string]string{paramRealm: c.realm},
		body:        []byte(form.Encode()),
		contentType: contentTypeForm,
	})
	if err != nil {
		return nil, err
	}
	var permissions []*Permission
	if err := json.Unmarshal(res.body, &permissions); err != nil {
		return nil, fmt.Errorf("decode response: %w", err)
	}
	return permissions, nil
}
