package keycloak

import (
	"net/http"
	"testing"
	"time"

	"go.uber.org/zap"
)

func TestClient_New(t *testing.T) {
	tt := []struct {
		testcase   string
		baseURL    string
		realm      string
		shouldPass bool
	}{
		{"Valid", "https://kc.example.com", "my-realm", true},
		{"Trailing slash trimmed", "https://kc.example.com/", "my-realm", true},
		{"Missing baseURL", "", "my-realm", false},
		{"Missing realm", "https://kc.example.com", "", false},
	}

	for _, tc := range tt {
		t.Run(tc.testcase, func(t *testing.T) {
			client, err := NewClient(tc.baseURL, tc.realm)
			if err != nil {
				if tc.shouldPass {
					t.Errorf("error creating client - %s", err)
					return
				}
				t.Logf("client not created. This is expected - %s", err)
				return
			}
			if !tc.shouldPass {
				t.Errorf("client created unexpectedly: %#v\n", client)
				return
			}
			t.Logf("client created successfully: realm=%s baseURL=%s", client.Realm(), client.BaseURL())
		})
	}
}

func TestClient_NewClient_InstallsServices(t *testing.T) {
	client, err := NewClient("https://kc", "r")
	if err != nil {
		t.Fatalf("error creating client - %s", err)
	}
	if client.Users == nil || client.Groups == nil || client.Roles == nil || client.Policies == nil {
		t.Fatal("one or more services were not initialised")
	}
}

func TestClient_Options(t *testing.T) {
	custom := &http.Client{Timeout: 99 * time.Second}
	logger := zap.NewExample()

	tt := []struct {
		testcase string
		option   Option
		assert   func(*testing.T, *Client)
	}{
		{
			"WithAccessToken seeds the bearer",
			WithAccessToken("seed"),
			func(t *testing.T, c *Client) {
				if c.AccessToken() != "seed" {
					t.Errorf("AccessToken = %q, want seed", c.AccessToken())
				}
			},
		},
		{
			"WithTimeout sets the default client timeout",
			WithTimeout(5 * time.Second),
			func(t *testing.T, c *Client) {
				if c.httpClient.Timeout != 5*time.Second {
					t.Errorf("Timeout = %v, want 5s", c.httpClient.Timeout)
				}
			},
		},
		{
			"WithHTTPClient replaces the http client",
			WithHTTPClient(custom),
			func(t *testing.T, c *Client) {
				if c.httpClient != custom {
					t.Error("custom http.Client was not installed")
				}
			},
		},
		{
			"WithLogger installs the supplied logger",
			WithLogger(logger),
			func(t *testing.T, c *Client) {
				if c.logger != logger {
					t.Error("logger was not installed")
				}
			},
		},
		{
			"WithInsecureSkipVerify enables InsecureSkipVerify on transport",
			WithInsecureSkipVerify(true),
			func(t *testing.T, c *Client) {
				tr, ok := c.httpClient.Transport.(*http.Transport)
				if !ok || tr.TLSClientConfig == nil || !tr.TLSClientConfig.InsecureSkipVerify {
					t.Error("InsecureSkipVerify did not propagate to transport")
				}
			},
		},
	}

	for _, tc := range tt {
		t.Run(tc.testcase, func(t *testing.T) {
			client, err := NewClient("https://kc", "r", tc.option)
			if err != nil {
				t.Fatalf("error creating client - %s", err)
			}
			tc.assert(t, client)
		})
	}
}

func TestClient_SetAccessToken(t *testing.T) {
	tt := []struct {
		testcase string
		seed     string
		set      string
		want     string
	}{
		{"Set then read", "", "tok", "tok"},
		{"Override seeded value", "old", "new", "new"},
		{"Clear with empty string", "tok", "", ""},
	}

	for _, tc := range tt {
		t.Run(tc.testcase, func(t *testing.T) {
			opts := []Option{}
			if tc.seed != "" {
				opts = append(opts, WithAccessToken(tc.seed))
			}
			client, err := NewClient("https://kc", "r", opts...)
			if err != nil {
				t.Fatalf("error creating client - %s", err)
			}
			client.SetAccessToken(tc.set)
			if got := client.AccessToken(); got != tc.want {
				t.Errorf("AccessToken = %q, want %q", got, tc.want)
			}
		})
	}
}
