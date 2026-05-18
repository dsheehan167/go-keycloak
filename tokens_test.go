package keycloak

import (
	"testing"
)

func TestToken_Get(t *testing.T) {
	testClient, err := NewClient(testAuth.BaseURL, testAuth.Realm)
	if err != nil {
		t.Errorf("error creating client - %s", err)
	}

	tt := []struct {
		testcase   string
		client     *Client
		request    TokenRequest
		shouldPass bool
	}{
		{
			"Client credentials grant",
			c,
			TokenRequest{GrantType: GrantClientCredentials, ClientID: "cli", ClientSecret: "sec"},
			true,
		},
		{
			"Password grant",
			c,
			TokenRequest{GrantType: GrantPassword, Username: "u", Password: "p"},
			true,
		},
		{
			"Unauthenticated client still works (token endpoint is unauth)",
			testClient,
			TokenRequest{GrantType: GrantClientCredentials, ClientID: "cli", ClientSecret: "sec"},
			true,
		},
	}

	for _, tc := range tt {
		t.Run(tc.testcase, func(t *testing.T) {
			token, err := tc.client.GetToken(ctx, tc.request)
			if err != nil {
				if tc.shouldPass {
					t.Errorf("error getting token - %s", err)
					return
				}
				t.Logf("token not returned. This is expected - %s", err)
				return
			}
			if !tc.shouldPass {
				t.Errorf("token returned unexpectedly: %#v\n", token)
				return
			}
			if token.AccessToken == "" {
				t.Errorf("empty AccessToken")
				return
			}
			t.Logf("token returned successfully: %#v\n", token)
		})
	}
}

func TestToken_Logout(t *testing.T) {
	tt := []struct {
		testcase   string
		client     *Client
		request    LogoutRequest
		shouldPass bool
	}{
		{
			"Valid logout",
			c,
			LogoutRequest{ClientID: "cli", RefreshToken: "RT"},
			true,
		},
		{
			"Empty fields",
			c,
			LogoutRequest{},
			true,
		},
	}

	for _, tc := range tt {
		t.Run(tc.testcase, func(t *testing.T) {
			err := tc.client.Logout(ctx, tc.request)
			if err != nil {
				if tc.shouldPass {
					t.Errorf("error logging out - %s", err)
					return
				}
				t.Logf("logout failed. This is expected - %s", err)
				return
			}
			if !tc.shouldPass {
				t.Errorf("logout succeeded unexpectedly")
				return
			}
			t.Logf("logout succeeded")
		})
	}
}
