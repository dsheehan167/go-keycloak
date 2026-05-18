package keycloak

import (
	"testing"
)

func TestPermissions_List(t *testing.T) {
	testClient, err := NewClient(testAuth.BaseURL, testAuth.Realm)
	if err != nil {
		t.Errorf("error creating client - %s", err)
	}

	tt := []struct {
		testcase   string
		client     *Client
		audience   string
		shouldPass bool
	}{
		{"Valid", c, testAudience, true},
		{"Unauthenticated client", testClient, testAudience, false},
		{"Missing audience", c, "", false},
	}

	for _, tc := range tt {
		t.Run(tc.testcase, func(t *testing.T) {
			perms, err := tc.client.ListPermissions(ctx, tc.audience)
			if err != nil {
				if tc.shouldPass {
					t.Errorf("error listing permissions - %s", err)
					return
				}
				t.Logf("permissions not returned. This is expected - %s", err)
				return
			}
			if !tc.shouldPass {
				t.Errorf("permissions returned unexpectedly: %#v\n", perms)
				return
			}
			t.Logf("%d permissions returned successfully", len(perms))
		})
	}
}
