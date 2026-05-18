package keycloak

import (
	"testing"

	"github.com/dsheehan167/go-utils/utils"
)

func TestRole_Get(t *testing.T) {
	testClient, err := NewClient(testAuth.BaseURL, testAuth.Realm)
	if err != nil {
		t.Errorf("error creating client - %s", err)
	}

	tt := []struct {
		testcase   string
		client     *Client
		roleID     string
		shouldPass bool
	}{
		{"Valid role", c, testRoleID, true},
		{"Unauthenticated client", testClient, testRoleID, false},
		{"Missing role ID", c, "", false},
		{"Invalid role ID", c, "invalid", false},
	}

	for _, tc := range tt {
		t.Run(tc.testcase, func(t *testing.T) {
			role, err := tc.client.Roles.Get(ctx, tc.roleID)
			if err != nil {
				if tc.shouldPass {
					t.Errorf("error getting role - %s", err)
					return
				}
				t.Logf("role not found. This is expected - %s", err)
				return
			}
			if !tc.shouldPass {
				t.Errorf("role returned unexpectedly: %#v\n", role)
				return
			}
			t.Logf("role found successfully: %#v\n", role)
		})
	}
}

func TestRole_GetClientRole(t *testing.T) {
	testClient, err := NewClient(testAuth.BaseURL, testAuth.Realm)
	if err != nil {
		t.Errorf("error creating client - %s", err)
	}

	tt := []struct {
		testcase   string
		client     *Client
		clientUUID string
		roleName   string
		shouldPass bool
	}{
		{"Valid", c, testClientAuthzUUID, testRoleName, true},
		{"Unauthenticated client", testClient, testClientAuthzUUID, testRoleName, false},
		{"Missing client UUID", c, "", testRoleName, false},
		{"Missing role name", c, testClientAuthzUUID, "", false},
		{"Invalid role name", c, testClientAuthzUUID, "invalid", false},
	}

	for _, tc := range tt {
		t.Run(tc.testcase, func(t *testing.T) {
			role, err := tc.client.Roles.GetClientRole(ctx, tc.clientUUID, tc.roleName)
			if err != nil {
				if tc.shouldPass {
					t.Errorf("error getting client role - %s", err)
					return
				}
				t.Logf("client role not found. This is expected - %s", err)
				return
			}
			if !tc.shouldPass {
				t.Errorf("client role returned unexpectedly: %#v\n", role)
				return
			}
			t.Logf("client role found successfully: %#v\n", role)
		})
	}
}

func TestRole_ListClientRoles(t *testing.T) {
	testClient, err := NewClient(testAuth.BaseURL, testAuth.Realm)
	if err != nil {
		t.Errorf("error creating client - %s", err)
	}

	tt := []struct {
		testcase   string
		client     *Client
		clientUUID string
		options    ListClientRolesOptions
		shouldPass bool
	}{
		{"Valid - no options", c, testClientAuthzUUID, ListClientRolesOptions{}, true},
		{
			"Valid - paginated and searched",
			c,
			testClientAuthzUUID,
			ListClientRolesOptions{
				Pagination:          Pagination{Max: 50},
				BriefRepresentation: true,
				Search:              "ad",
			},
			true,
		},
		{"Unauthenticated client", testClient, testClientAuthzUUID, ListClientRolesOptions{}, false},
		{"Missing client UUID", c, "", ListClientRolesOptions{}, false},
		{"Invalid client UUID", c, "invalid", ListClientRolesOptions{}, false},
	}

	for _, tc := range tt {
		t.Run(tc.testcase, func(t *testing.T) {
			roles, err := tc.client.Roles.ListClientRoles(ctx, tc.clientUUID, tc.options)
			if err != nil {
				if tc.shouldPass {
					t.Errorf("error listing client roles - %s", err)
					return
				}
				t.Logf("roles not listed. This is expected - %s", err)
				return
			}
			if !tc.shouldPass {
				t.Errorf("%d roles listed unexpectedly!", len(roles))
				return
			}
			t.Logf("%d roles listed successfully!", len(roles))
		})
	}
}

func TestRole_CreateClientRole(t *testing.T) {
	testClient, err := NewClient(testAuth.BaseURL, testAuth.Realm)
	if err != nil {
		t.Errorf("error creating client - %s", err)
	}

	tt := []struct {
		testcase   string
		client     *Client
		clientUUID string
		options    CreateClientRoleOptions
		shouldPass bool
	}{
		{"Valid", c, testClientAuthzUUID, CreateClientRoleOptions{Name: testRoleName}, true},
		{"Unauthenticated client", testClient, testClientAuthzUUID, CreateClientRoleOptions{Name: testRoleName}, false},
		{"Missing client UUID", c, "", CreateClientRoleOptions{Name: testRoleName}, false},
		{"Missing role name", c, testClientAuthzUUID, CreateClientRoleOptions{}, false},
		{"Invalid client UUID", c, "invalid", CreateClientRoleOptions{Name: testRoleName}, false},
	}

	for _, tc := range tt {
		t.Run(tc.testcase, func(t *testing.T) {
			role, err := tc.client.Roles.CreateClientRole(ctx, tc.clientUUID, tc.options)
			if err != nil {
				if tc.shouldPass {
					t.Errorf("error creating role - %s", err)
					return
				}
				t.Logf("role not created. This is expected - %s", err)
				return
			}
			if !tc.shouldPass {
				t.Errorf("role created unexpectedly: %#v\n", role)
				return
			}
			t.Logf("role created successfully: %#v\n", role)
		})
	}
}

func TestRole_UpdateClientRole(t *testing.T) {
	testClient, err := NewClient(testAuth.BaseURL, testAuth.Realm)
	if err != nil {
		t.Errorf("error creating client - %s", err)
	}

	tt := []struct {
		testcase   string
		client     *Client
		clientUUID string
		roleName   string
		options    UpdateClientRoleOptions
		shouldPass bool
	}{
		{
			"Valid",
			c,
			testClientAuthzUUID,
			testRoleName,
			UpdateClientRoleOptions{Description: utils.String("updated description")},
			true,
		},
		{"Unauthenticated client", testClient, testClientAuthzUUID, testRoleName, UpdateClientRoleOptions{}, false},
		{"Missing client UUID", c, "", testRoleName, UpdateClientRoleOptions{}, false},
		{"Missing role name", c, testClientAuthzUUID, "", UpdateClientRoleOptions{}, false},
		{"Invalid role name", c, testClientAuthzUUID, "invalid", UpdateClientRoleOptions{}, false},
	}

	for _, tc := range tt {
		t.Run(tc.testcase, func(t *testing.T) {
			role, err := tc.client.Roles.UpdateClientRole(ctx, tc.clientUUID, tc.roleName, tc.options)
			if err != nil {
				if tc.shouldPass {
					t.Errorf("error updating role - %s", err)
					return
				}
				t.Logf("role not updated. This is expected - %s", err)
				return
			}
			if !tc.shouldPass {
				t.Errorf("role updated unexpectedly: %#v\n", role)
				return
			}
			t.Logf("role updated successfully: %#v\n", role)
		})
	}
}

func TestRole_DeleteClientRole(t *testing.T) {
	testClient, err := NewClient(testAuth.BaseURL, testAuth.Realm)
	if err != nil {
		t.Errorf("error creating client - %s", err)
	}

	tt := []struct {
		testcase   string
		client     *Client
		clientUUID string
		roleName   string
		shouldPass bool
	}{
		{"Valid", c, testClientAuthzUUID, testRoleName, true},
		{"Unauthenticated client", testClient, testClientAuthzUUID, testRoleName, false},
		{"Missing client UUID", c, "", testRoleName, false},
		{"Missing role name", c, testClientAuthzUUID, "", false},
		{"Invalid role name", c, testClientAuthzUUID, "invalid", false},
	}

	for _, tc := range tt {
		t.Run(tc.testcase, func(t *testing.T) {
			err := tc.client.Roles.DeleteClientRole(ctx, tc.clientUUID, tc.roleName)
			if err != nil {
				if tc.shouldPass {
					t.Errorf("error deleting role - %s", err)
					return
				}
				t.Logf("role not deleted. This is expected - %s", err)
				return
			}
			if !tc.shouldPass {
				t.Errorf("role deleted unexpectedly")
				return
			}
			t.Logf("role deleted successfully")
		})
	}
}

func TestRole_ListClientRoleUsers(t *testing.T) {
	testClient, err := NewClient(testAuth.BaseURL, testAuth.Realm)
	if err != nil {
		t.Errorf("error creating client - %s", err)
	}

	tt := []struct {
		testcase   string
		client     *Client
		clientUUID string
		roleName   string
		options    ListRoleMembersOptions
		shouldPass bool
	}{
		{"Valid", c, testClientAuthzUUID, testRoleName, ListRoleMembersOptions{}, true},
		{"Unauthenticated client", testClient, testClientAuthzUUID, testRoleName, ListRoleMembersOptions{}, false},
		{"Missing client UUID", c, "", testRoleName, ListRoleMembersOptions{}, false},
		{"Missing role name", c, testClientAuthzUUID, "", ListRoleMembersOptions{}, false},
		{"Invalid role name", c, testClientAuthzUUID, "invalid", ListRoleMembersOptions{}, false},
	}

	for _, tc := range tt {
		t.Run(tc.testcase, func(t *testing.T) {
			users, err := tc.client.Roles.ListClientRoleUsers(ctx, tc.clientUUID, tc.roleName, tc.options)
			if err != nil {
				if tc.shouldPass {
					t.Errorf("error listing role users - %s", err)
					return
				}
				t.Logf("users not listed. This is expected - %s", err)
				return
			}
			if !tc.shouldPass {
				t.Errorf("users listed unexpectedly: %#v\n", users)
				return
			}
			t.Logf("%d users returned successfully", len(users))
		})
	}
}

func TestRole_ListClientRoleGroups(t *testing.T) {
	testClient, err := NewClient(testAuth.BaseURL, testAuth.Realm)
	if err != nil {
		t.Errorf("error creating client - %s", err)
	}

	tt := []struct {
		testcase   string
		client     *Client
		clientUUID string
		roleName   string
		options    ListRoleMembersOptions
		shouldPass bool
	}{
		{"Valid", c, testClientAuthzUUID, testRoleName, ListRoleMembersOptions{}, true},
		{"Unauthenticated client", testClient, testClientAuthzUUID, testRoleName, ListRoleMembersOptions{}, false},
		{"Missing client UUID", c, "", testRoleName, ListRoleMembersOptions{}, false},
		{"Missing role name", c, testClientAuthzUUID, "", ListRoleMembersOptions{}, false},
		{"Invalid role name", c, testClientAuthzUUID, "invalid", ListRoleMembersOptions{}, false},
	}

	for _, tc := range tt {
		t.Run(tc.testcase, func(t *testing.T) {
			groups, err := tc.client.Roles.ListClientRoleGroups(ctx, tc.clientUUID, tc.roleName, tc.options)
			if err != nil {
				if tc.shouldPass {
					t.Errorf("error listing role groups - %s", err)
					return
				}
				t.Logf("groups not listed. This is expected - %s", err)
				return
			}
			if !tc.shouldPass {
				t.Errorf("groups listed unexpectedly: %#v\n", groups)
				return
			}
			t.Logf("%d groups returned successfully", len(groups))
		})
	}
}
