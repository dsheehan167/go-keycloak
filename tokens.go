package keycloak

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
)

// Token is the response returned from the OIDC token endpoint.
type Token struct {
	AccessToken      string `json:"access_token"`
	ExpiresIn        int64  `json:"expires_in"`
	RefreshExpiresIn int64  `json:"refresh_expires_in"`
	RefreshToken     string `json:"refresh_token"`
	TokenType        string `json:"token_type"`
	SessionState     string `json:"session_state"`
	Scope            string `json:"scope"`
}

// TokenRequest collects the parameters used to obtain a token. Only the
// fields relevant to the chosen GrantType need to be populated.
type TokenRequest struct {
	ClientID            string
	ClientSecret        string
	GrantType           GrantType
	RefreshToken        string
	Scope               string
	ResponseType        string
	Permission          string
	Username            string
	Password            string
	TOTP                string
	Code                string
	RedirectURI         string
	ClientAssertionType string
	ClientAssertion     string
	SubjectToken        string
	SubjectTokenType    TokenType
	RequestedSubject    string
	Audience            string
	RequestedTokenType  TokenType
	CodeVerifier        string
}

func (r TokenRequest) form() url.Values {
	v := url.Values{}
	set := func(k, val string) {
		if val != "" {
			v.Set(k, val)
		}
	}
	set("client_id", r.ClientID)
	set("client_secret", r.ClientSecret)
	set("grant_type", r.GrantType.String())
	set("refresh_token", r.RefreshToken)
	set("scope", r.Scope)
	set("response_type", r.ResponseType)
	set("permission", r.Permission)
	set("username", r.Username)
	set("password", r.Password)
	set("totp", r.TOTP)
	set("code", r.Code)
	set("redirect_uri", r.RedirectURI)
	set("client_assertion_type", r.ClientAssertionType)
	set("client_assertion", r.ClientAssertion)
	set("code_verifier", r.CodeVerifier)
	set("subject_token", r.SubjectToken)
	set("subject_token_type", r.SubjectTokenType.String())
	set("requested_subject", r.RequestedSubject)
	set("audience", r.Audience)
	set("requested_token_type", r.RequestedTokenType.String())
	return v
}

// LogoutRequest collects the parameters used to terminate a session.
type LogoutRequest struct {
	ClientID     string
	ClientSecret string
	RefreshToken string
}

func (r LogoutRequest) form() url.Values {
	v := url.Values{}
	if r.ClientID != "" {
		v.Set("client_id", r.ClientID)
	}
	if r.ClientSecret != "" {
		v.Set("client_secret", r.ClientSecret)
	}
	if r.RefreshToken != "" {
		v.Set("refresh_token", r.RefreshToken)
	}
	return v
}

// GetToken requests a token from /protocol/openid-connect/token. The
// returned token is not automatically installed on the client — call
// Client.SetAccessToken when you want to use it for subsequent admin
// requests.
func (c *Client) GetToken(ctx context.Context, req TokenRequest) (*Token, error) {
	res, err := c.do(ctx, requestSpec{
		method:      http.MethodPost,
		endpoint:        pathToken,
		pathParams:  map[string]string{paramRealm: c.realm},
		body:        []byte(req.form().Encode()),
		contentType: contentTypeForm,
	})
	if err != nil {
		return nil, err
	}
	var token Token
	if err := json.Unmarshal(res.body, &token); err != nil {
		return nil, fmt.Errorf("decode response: %w", err)
	}
	return &token, nil
}

// Logout invalidates a session at /protocol/openid-connect/logout.
func (c *Client) Logout(ctx context.Context, req LogoutRequest) error {
	_, err := c.do(ctx, requestSpec{
		method:      http.MethodPost,
		endpoint:        pathLogout,
		pathParams:  map[string]string{paramRealm: c.realm},
		body:        []byte(req.form().Encode()),
		contentType: contentTypeForm,
	})
	return err
}
