package keycloak

import (
	"testing"
)

func TestCerts_List(t *testing.T) {
	tt := []struct {
		testcase   string
		client     *Client
		shouldPass bool
	}{
		{"Valid", c, true},
	}

	for _, tc := range tt {
		t.Run(tc.testcase, func(t *testing.T) {
			certs, err := tc.client.ListCerts(ctx)
			if err != nil {
				if tc.shouldPass {
					t.Errorf("error listing certs - %s", err)
					return
				}
				t.Logf("certs not returned. This is expected - %s", err)
				return
			}
			if !tc.shouldPass {
				t.Errorf("certs returned unexpectedly: %#v\n", certs)
				return
			}
			if len(certs) == 0 {
				t.Errorf("expected at least one cert")
				return
			}
			t.Logf("%d certs returned successfully", len(certs))
		})
	}
}
