package keycloak

import (
	"crypto/tls"
	"errors"
	"net/http"
	"strings"
	"sync"
	"time"

	"go.uber.org/zap"
)

// defaultTimeout is applied when no http.Client is supplied via options.
const defaultTimeout = 30 * time.Second

// Client is the top-level entry point of the package. It is safe for
// concurrent use; the access token is guarded by a mutex.
//
// High-method resources are reached through services hanging off the
// client: Users, Groups, Roles, Policies. One-shot endpoints (token,
// logout, certs, permissions) are methods on *Client directly.
type Client struct {
	httpClient *http.Client
	baseURL    string
	realm      string
	logger     *zap.Logger

	mu          sync.RWMutex
	accessToken string

	Users    *UsersService
	Groups   *GroupsService
	Roles    *RolesService
	Policies *PoliciesService
}

// Option configures a Client. Options are applied in the order they are
// passed to NewClient.
type Option func(*Client)

// WithLogger installs a zap logger. The default is zap.NewNop().
func WithLogger(l *zap.Logger) Option {
	return func(c *Client) {
		if l != nil {
			c.logger = l
		}
	}
}

// WithHTTPClient lets callers supply a fully configured http.Client (for
// example, one wired into an existing tracing or metrics transport). When
// supplied this overrides WithTimeout and WithInsecureSkipVerify entirely;
// the caller owns the transport.
func WithHTTPClient(h *http.Client) Option {
	return func(c *Client) {
		if h != nil {
			c.httpClient = h
		}
	}
}

// WithTimeout sets the timeout on the default http.Client. Ignored if
// WithHTTPClient is also supplied.
func WithTimeout(d time.Duration) Option {
	return func(c *Client) {
		if d > 0 {
			c.httpClient.Timeout = d
		}
	}
}

// WithInsecureSkipVerify disables TLS certificate verification on the
// default http.Client. Intended for local development against self-signed
// Keycloak instances — do not use in production. Ignored if WithHTTPClient
// is also supplied.
func WithInsecureSkipVerify(skip bool) Option {
	return func(c *Client) {
		if !skip {
			return
		}
		c.httpClient.Transport = &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, //nolint:gosec // opt-in
		}
	}
}

// WithAccessToken seeds the client with a bearer token. Equivalent to
// calling SetAccessToken after construction.
func WithAccessToken(token string) Option {
	return func(c *Client) {
		c.accessToken = token
	}
}

// NewClient constructs a Client. baseURL must be the scheme+host (and
// optional path prefix) of the Keycloak server — e.g.
// "https://kc.example.com" or "https://kc.example.com/auth". The trailing
// slash, if any, is trimmed.
func NewClient(baseURL, realm string, opts ...Option) (*Client, error) {
	baseURL = strings.TrimRight(baseURL, "/")
	if err := errors.Join(
		required("baseURL", baseURL),
		required("realm", realm),
	); err != nil {
		return nil, err
	}

	c := &Client{
		baseURL:    baseURL,
		realm:      realm,
		logger:     zap.NewNop(),
		httpClient: &http.Client{Timeout: defaultTimeout},
	}
	for _, opt := range opts {
		opt(c)
	}
	c.Users = &UsersService{client: c}
	c.Groups = &GroupsService{client: c}
	c.Roles = &RolesService{client: c}
	c.Policies = &PoliciesService{client: c}
	return c, nil
}

// SetAccessToken installs a bearer token used by all subsequent admin
// requests. Pass an empty string to clear it.
func (c *Client) SetAccessToken(token string) {
	c.mu.Lock()
	c.accessToken = token
	c.mu.Unlock()
}

// AccessToken returns the currently configured bearer token.
func (c *Client) AccessToken() string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.accessToken
}

// Realm returns the realm the client was constructed with.
func (c *Client) Realm() string { return c.realm }

// BaseURL returns the base URL the client was constructed with.
func (c *Client) BaseURL() string { return c.baseURL }
