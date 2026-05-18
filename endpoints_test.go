package keycloak

import (
	"net/url"
	"strings"
	"testing"
)

func TestEndpoints_BuildEndpoint(t *testing.T) {
	tt := []struct {
		testcase   string
		template   string
		pathParams map[string]string
		query      url.Values
		want       string
		shouldPass bool
	}{
		{
			"User path with realm and user",
			pathUser,
			map[string]string{paramRealm: "r1", paramUser: "u1"},
			nil,
			"/admin/realms/r1/users/u1",
			true,
		},
		{
			"Policy role-update path",
			pathClientPolicyRole,
			map[string]string{paramRealm: "r", paramClientUUID: "cu", paramPolicy: "p"},
			nil,
			"/admin/realms/r/clients/cu/authz/resource-server/policy/role/p",
			true,
		},
		{
			"Template with no placeholders is unchanged",
			"/static",
			nil,
			nil,
			"/static",
			true,
		},
		{
			"Path with query params appended",
			pathUsers,
			map[string]string{paramRealm: "r1"},
			url.Values{"first": {"0"}, "max": {"50"}},
			"/admin/realms/r1/users?first=0&max=50",
			true,
		},
		{
			"Missing key returns error",
			pathUser,
			map[string]string{paramRealm: "r1"},
			nil,
			"",
			false,
		},
	}

	for _, tc := range tt {
		t.Run(tc.testcase, func(t *testing.T) {
			got, err := buildEndpoint(tc.template, tc.pathParams, tc.query)
			if err != nil {
				if tc.shouldPass {
					t.Errorf("unexpected error - %s", err)
					return
				}
				t.Logf("rejected as expected: %s", err)
				return
			}
			if !tc.shouldPass {
				t.Errorf("expected error but got result %q", got)
				return
			}
			if got != tc.want {
				t.Errorf("buildEndpoint = %q, want %q", got, tc.want)
				return
			}
			if strings.ContainsAny(strings.SplitN(got, "?", 2)[0], "{}") {
				t.Errorf("buildEndpoint left placeholders in path: %q", got)
				return
			}
			t.Logf("built successfully: %s", got)
		})
	}
}
