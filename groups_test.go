package keycloak

import (
	"testing"
)

func TestGroup_Get(t *testing.T) {
	testClient, err := NewClient(testAuth.BaseURL, testAuth.Realm)
	if err != nil {
		t.Errorf("error creating client - %s", err)
	}

	tt := []struct {
		testcase   string
		client     *Client
		groupID    string
		shouldPass bool
	}{
		{"Valid group", c, testGroupID, true},
		{"Unauthenticated client", testClient, testGroupID, false},
		{"Missing group ID", c, "", false},
		{"Invalid group ID", c, "invalid", false},
	}

	for _, tc := range tt {
		t.Run(tc.testcase, func(t *testing.T) {
			group, err := tc.client.Groups.Get(ctx, tc.groupID)
			if err != nil {
				if tc.shouldPass {
					t.Errorf("error getting group - %s", err)
					return
				}
				t.Logf("group not found. This is expected - %s", err)
				return
			}
			if !tc.shouldPass {
				t.Errorf("group returned unexpectedly: %#v\n", group)
				return
			}
			t.Logf("group found successfully: %#v\n", group)
		})
	}
}

func TestGroup_List(t *testing.T) {
	testClient, err := NewClient(testAuth.BaseURL, testAuth.Realm)
	if err != nil {
		t.Errorf("error creating client - %s", err)
	}

	tt := []struct {
		testcase   string
		client     *Client
		options    ListGroupsOptions
		shouldPass bool
	}{
		{"Valid - no filters", c, ListGroupsOptions{}, true},
		{
			"Valid - paginated and searched",
			c,
			ListGroupsOptions{
				Pagination:          Pagination{First: 0, Max: 10},
				BriefRepresentation: true,
				Search:              "ad",
			},
			true,
		},
		{"Unauthenticated client", testClient, ListGroupsOptions{}, false},
	}

	for _, tc := range tt {
		t.Run(tc.testcase, func(t *testing.T) {
			groups, err := tc.client.Groups.List(ctx, tc.options)
			if err != nil {
				if tc.shouldPass {
					t.Errorf("error listing groups - %s", err)
					return
				}
				t.Logf("groups not listed. This is expected - %s", err)
				return
			}
			if !tc.shouldPass {
				t.Errorf("%d groups listed unexpectedly!", len(groups))
				return
			}
			t.Logf("%d groups listed successfully!", len(groups))
		})
	}
}

func TestGroup_Create(t *testing.T) {
	testClient, err := NewClient(testAuth.BaseURL, testAuth.Realm)
	if err != nil {
		t.Errorf("error creating client - %s", err)
	}

	tt := []struct {
		testcase   string
		client     *Client
		options    CreateGroupOptions
		shouldPass bool
	}{
		{"Valid", c, CreateGroupOptions{Name: testGroupName}, true},
		{"Unauthenticated client", testClient, CreateGroupOptions{Name: testGroupName}, false},
		{"Missing name", c, CreateGroupOptions{}, false},
	}

	for _, tc := range tt {
		t.Run(tc.testcase, func(t *testing.T) {
			group, err := tc.client.Groups.Create(ctx, tc.options)
			if err != nil {
				if tc.shouldPass {
					t.Errorf("error creating group - %s", err)
					return
				}
				t.Logf("group not created. This is expected - %s", err)
				return
			}
			if !tc.shouldPass {
				t.Errorf("group created unexpectedly: %#v\n", group)
				return
			}
			t.Logf("group created successfully: %#v\n", group)
		})
	}
}

func TestGroup_Update(t *testing.T) {
	testClient, err := NewClient(testAuth.BaseURL, testAuth.Realm)
	if err != nil {
		t.Errorf("error creating client - %s", err)
	}

	tt := []struct {
		testcase   string
		client     *Client
		groupID    string
		options    UpdateGroupOptions
		shouldPass bool
	}{
		{"Valid", c, testGroupID, UpdateGroupOptions{Name: "renamed"}, true},
		{"Unauthenticated client", testClient, testGroupID, UpdateGroupOptions{}, false},
		{"Missing group ID", c, "", UpdateGroupOptions{}, false},
		{"Invalid group ID", c, "invalid", UpdateGroupOptions{}, false},
	}

	for _, tc := range tt {
		t.Run(tc.testcase, func(t *testing.T) {
			group, err := tc.client.Groups.Update(ctx, tc.groupID, tc.options)
			if err != nil {
				if tc.shouldPass {
					t.Errorf("error updating group - %s", err)
					return
				}
				t.Logf("group not updated. This is expected - %s", err)
				return
			}
			if !tc.shouldPass {
				t.Errorf("group updated unexpectedly: %#v\n", group)
				return
			}
			t.Logf("group updated successfully: %#v\n", group)
		})
	}
}

func TestGroup_Delete(t *testing.T) {
	testClient, err := NewClient(testAuth.BaseURL, testAuth.Realm)
	if err != nil {
		t.Errorf("error creating client - %s", err)
	}

	tt := []struct {
		testcase   string
		client     *Client
		groupID    string
		shouldPass bool
	}{
		{"Valid", c, testGroupID, true},
		{"Unauthenticated client", testClient, testGroupID, false},
		{"Missing group ID", c, "", false},
		{"Invalid group ID", c, "invalid", false},
	}

	for _, tc := range tt {
		t.Run(tc.testcase, func(t *testing.T) {
			err := tc.client.Groups.Delete(ctx, tc.groupID)
			if err != nil {
				if tc.shouldPass {
					t.Errorf("error deleting group - %s", err)
					return
				}
				t.Logf("group not deleted. This is expected - %s", err)
				return
			}
			if !tc.shouldPass {
				t.Errorf("group deleted unexpectedly")
				return
			}
			t.Logf("group deleted successfully")
		})
	}
}

func TestGroup_ListMembers(t *testing.T) {
	testClient, err := NewClient(testAuth.BaseURL, testAuth.Realm)
	if err != nil {
		t.Errorf("error creating client - %s", err)
	}

	tt := []struct {
		testcase   string
		client     *Client
		groupID    string
		options    ListGroupMembersOptions
		shouldPass bool
	}{
		{
			"Valid",
			c,
			testGroupID,
			ListGroupMembersOptions{Pagination: Pagination{Max: 50}, BriefRepresentation: true},
			true,
		},
		{"Unauthenticated client", testClient, testGroupID, ListGroupMembersOptions{}, false},
		{"Missing group ID", c, "", ListGroupMembersOptions{}, false},
		{"Invalid group ID", c, "invalid", ListGroupMembersOptions{}, false},
	}

	for _, tc := range tt {
		t.Run(tc.testcase, func(t *testing.T) {
			users, err := tc.client.Groups.ListMembers(ctx, tc.groupID, tc.options)
			if err != nil {
				if tc.shouldPass {
					t.Errorf("error listing members - %s", err)
					return
				}
				t.Logf("members not listed. This is expected - %s", err)
				return
			}
			if !tc.shouldPass {
				t.Errorf("members listed unexpectedly: %#v\n", users)
				return
			}
			t.Logf("%d members returned successfully", len(users))
		})
	}
}

func TestGroup_ListClientRoles(t *testing.T) {
	testClient, err := NewClient(testAuth.BaseURL, testAuth.Realm)
	if err != nil {
		t.Errorf("error creating client - %s", err)
	}

	tt := []struct {
		testcase   string
		client     *Client
		clientUUID string
		groupID    string
		shouldPass bool
	}{
		{"Valid", c, testClientAuthzUUID, testGroupID, true},
		{"Unauthenticated client", testClient, testClientAuthzUUID, testGroupID, false},
		{"Missing client UUID", c, "", testGroupID, false},
		{"Missing group ID", c, testClientAuthzUUID, "", false},
		{"Invalid group ID", c, testClientAuthzUUID, "invalid", false},
	}

	for _, tc := range tt {
		t.Run(tc.testcase, func(t *testing.T) {
			roles, err := tc.client.Groups.ListClientRoles(ctx, tc.clientUUID, tc.groupID)
			if err != nil {
				if tc.shouldPass {
					t.Errorf("error listing group roles - %s", err)
					return
				}
				t.Logf("roles not listed. This is expected - %s", err)
				return
			}
			if !tc.shouldPass {
				t.Errorf("roles listed unexpectedly: %#v\n", roles)
				return
			}
			t.Logf("%d roles returned successfully", len(roles))
		})
	}
}

func TestGroup_AddClientRoles(t *testing.T) {
	testClient, err := NewClient(testAuth.BaseURL, testAuth.Realm)
	if err != nil {
		t.Errorf("error creating client - %s", err)
	}

	tt := []struct {
		testcase   string
		client     *Client
		clientUUID string
		groupID    string
		roleIDs    []string
		shouldPass bool
	}{
		{"Valid", c, testClientAuthzUUID, testGroupID, []string{testRoleID}, true},
		{"Unauthenticated client", testClient, testClientAuthzUUID, testGroupID, []string{testRoleID}, false},
		{"Missing client UUID", c, "", testGroupID, []string{testRoleID}, false},
		{"Missing group ID", c, testClientAuthzUUID, "", []string{testRoleID}, false},
		{"Missing roles", c, testClientAuthzUUID, testGroupID, nil, false},
		{"Unknown role", c, testClientAuthzUUID, testGroupID, []string{"does-not-exist"}, false},
	}

	for _, tc := range tt {
		t.Run(tc.testcase, func(t *testing.T) {
			roles, err := tc.client.Groups.AddClientRoles(ctx, tc.clientUUID, tc.groupID, tc.roleIDs)
			if err != nil {
				if tc.shouldPass {
					t.Errorf("error adding group roles - %s", err)
					return
				}
				t.Logf("roles not added. This is expected - %s", err)
				return
			}
			if !tc.shouldPass {
				t.Errorf("roles added unexpectedly: %#v\n", roles)
				return
			}
			t.Logf("%d roles after add", len(roles))
		})
	}
}

func TestGroup_RemoveClientRoles(t *testing.T) {
	testClient, err := NewClient(testAuth.BaseURL, testAuth.Realm)
	if err != nil {
		t.Errorf("error creating client - %s", err)
	}

	tt := []struct {
		testcase   string
		client     *Client
		clientUUID string
		groupID    string
		roleIDs    []string
		shouldPass bool
	}{
		{"Valid", c, testClientAuthzUUID, testGroupID, []string{testRoleID}, true},
		{"Unauthenticated client", testClient, testClientAuthzUUID, testGroupID, []string{testRoleID}, false},
		{"Missing client UUID", c, "", testGroupID, []string{testRoleID}, false},
		{"Missing group ID", c, testClientAuthzUUID, "", []string{testRoleID}, false},
		{"Missing roles", c, testClientAuthzUUID, testGroupID, nil, false},
	}

	for _, tc := range tt {
		t.Run(tc.testcase, func(t *testing.T) {
			roles, err := tc.client.Groups.RemoveClientRoles(ctx, tc.clientUUID, tc.groupID, tc.roleIDs)
			if err != nil {
				if tc.shouldPass {
					t.Errorf("error removing group roles - %s", err)
					return
				}
				t.Logf("roles not removed. This is expected - %s", err)
				return
			}
			if !tc.shouldPass {
				t.Errorf("roles removed unexpectedly: %#v\n", roles)
				return
			}
			t.Logf("%d roles after remove", len(roles))
		})
	}
}

func TestGroup_IDFromLocation(t *testing.T) {
	tt := []struct {
		testcase   string
		location   string
		want       string
		shouldPass bool
	}{
		{"Absolute URL", "http://kc/admin/realms/r/groups/abc-123", "abc-123", true},
		{"Relative path", "/admin/realms/r/groups/abc-123", "abc-123", true},
		{"Trailing slash stripped", "/admin/realms/r/groups/abc-123/", "abc-123", true},
		{"Empty header", "", "", false},
		{"Just a slash", "/", "", false},
	}

	for _, tc := range tt {
		t.Run(tc.testcase, func(t *testing.T) {
			got, err := idFromLocation(tc.location)
			if err != nil {
				if tc.shouldPass {
					t.Errorf("unexpected error - %s", err)
					return
				}
				t.Logf("rejected as expected: %s", err)
				return
			}
			if !tc.shouldPass {
				t.Errorf("expected error but got %q", got)
				return
			}
			if got != tc.want {
				t.Errorf("idFromLocation = %q, want %q", got, tc.want)
				return
			}
			t.Logf("extracted %q", got)
		})
	}
}
