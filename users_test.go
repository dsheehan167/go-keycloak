package keycloak

import (
	"testing"
)

func TestUser_Get(t *testing.T) {
	testClient, err := NewClient(testAuth.BaseURL, testAuth.Realm)
	if err != nil {
		t.Errorf("error creating client - %s", err)
	}

	tt := []struct {
		testcase   string
		client     *Client
		userID     string
		shouldPass bool
	}{
		{"Valid user", c, testUserID, true},
		{"Unauthenticated client", testClient, testUserID, false},
		{"Missing user ID", c, "", false},
		{"Invalid user ID", c, testInvalid, false},
	}

	for _, tc := range tt {
		t.Run(tc.testcase, func(t *testing.T) {
			user, err := tc.client.Users.Get(ctx, tc.userID)
			if err != nil {
				if tc.shouldPass {
					t.Errorf("error getting user - %s", err)
					return
				}
				t.Logf("user not found. This is expected - %s", err)
				return
			}
			if !tc.shouldPass {
				t.Errorf("user returned unexpectedly: %#v\n", user)
				return
			}
			t.Logf("user found successfully: %#v\n", user)
		})
	}
}

func TestUser_List(t *testing.T) {
	testClient, err := NewClient(testAuth.BaseURL, testAuth.Realm)
	if err != nil {
		t.Errorf("error creating client - %s", err)
	}

	enabled := true
	tt := []struct {
		testcase   string
		client     *Client
		options    ListUsersOptions
		shouldPass bool
	}{
		{"Valid - no filters", c, ListUsersOptions{}, true},
		{
			"Valid - with options",
			c,
			ListUsersOptions{
				Pagination:          Pagination{First: 0, Max: 50},
				BriefRepresentation: true,
				Enabled:             &enabled,
				Search:              "alice",
			},
			true,
		},
		{"Unauthenticated client", testClient, ListUsersOptions{}, false},
	}

	for _, tc := range tt {
		t.Run(tc.testcase, func(t *testing.T) {
			users, err := tc.client.Users.List(ctx, tc.options)
			if err != nil {
				if tc.shouldPass {
					t.Errorf("error listing users - %s", err)
					return
				}
				t.Logf("users not listed. This is expected - %s", err)
				return
			}
			if !tc.shouldPass {
				t.Errorf("%d users listed unexpectedly!", len(users))
				return
			}
			t.Logf("%d users listed successfully!", len(users))
		})
	}
}

func TestUser_Create(t *testing.T) {
	testClient, err := NewClient(testAuth.BaseURL, testAuth.Realm)
	if err != nil {
		t.Errorf("error creating client - %s", err)
	}

	tt := []struct {
		testcase   string
		client     *Client
		options    CreateUserOptions
		shouldPass bool
	}{
		{
			"Valid",
			c,
			CreateUserOptions{
				Username:      testUsername,
				Email:         "alice@example.com",
				Enabled:       true,
				EmailVerified: true,
				Credentials:   []Credential{{Type: "password", Value: "s3cret", Temporary: true}},
			},
			true,
		},
		{"Unauthenticated client", testClient, CreateUserOptions{Username: testUsername}, false},
		{"Missing username", c, CreateUserOptions{}, false},
	}

	for _, tc := range tt {
		t.Run(tc.testcase, func(t *testing.T) {
			user, err := tc.client.Users.Create(ctx, tc.options)
			if err != nil {
				if tc.shouldPass {
					t.Errorf("error creating user - %s", err)
					return
				}
				t.Logf("user not created. This is expected - %s", err)
				return
			}
			if !tc.shouldPass {
				t.Errorf("user created unexpectedly: %#v\n", user)
				return
			}
			t.Logf("user created successfully: %#v\n", user)
		})
	}
}

func TestUser_Update(t *testing.T) {
	testClient, err := NewClient(testAuth.BaseURL, testAuth.Realm)
	if err != nil {
		t.Errorf("error creating client - %s", err)
	}

	enabled := false
	tt := []struct {
		testcase   string
		client     *Client
		userID     string
		options    UpdateUserOptions
		shouldPass bool
	}{
		{"Valid", c, testUserID, UpdateUserOptions{FirstName: "renamed", Enabled: &enabled}, true},
		{"Unauthenticated client", testClient, testUserID, UpdateUserOptions{FirstName: "renamed"}, false},
		{"Missing user ID", c, "", UpdateUserOptions{FirstName: "renamed"}, false},
		{"Invalid user ID", c, testInvalid, UpdateUserOptions{FirstName: "renamed"}, false},
	}

	for _, tc := range tt {
		t.Run(tc.testcase, func(t *testing.T) {
			user, err := tc.client.Users.Update(ctx, tc.userID, tc.options)
			if err != nil {
				if tc.shouldPass {
					t.Errorf("error updating user - %s", err)
					return
				}
				t.Logf("user not updated. This is expected - %s", err)
				return
			}
			if !tc.shouldPass {
				t.Errorf("user updated unexpectedly: %#v\n", user)
				return
			}
			t.Logf("user updated successfully: %#v\n", user)
		})
	}
}

func TestUser_ListClientRoles(t *testing.T) {
	testClient, err := NewClient(testAuth.BaseURL, testAuth.Realm)
	if err != nil {
		t.Errorf("error creating client - %s", err)
	}

	tt := []struct {
		testcase   string
		client     *Client
		clientUUID string
		userID     string
		shouldPass bool
	}{
		{"Valid", c, testClientAuthzUUID, testUserID, true},
		{"Unauthenticated client", testClient, testClientAuthzUUID, testUserID, false},
		{"Missing client UUID", c, "", testUserID, false},
		{"Missing user ID", c, testClientAuthzUUID, "", false},
		{"Invalid user ID", c, testClientAuthzUUID, testInvalid, false},
	}

	for _, tc := range tt {
		t.Run(tc.testcase, func(t *testing.T) {
			roles, err := tc.client.Users.ListClientRoles(ctx, tc.clientUUID, tc.userID)
			if err != nil {
				if tc.shouldPass {
					t.Errorf("error listing user roles - %s", err)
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

func TestUser_AddClientRoles(t *testing.T) {
	testClient, err := NewClient(testAuth.BaseURL, testAuth.Realm)
	if err != nil {
		t.Errorf("error creating client - %s", err)
	}

	tt := []struct {
		testcase   string
		client     *Client
		clientUUID string
		userID     string
		roleIDs    []string
		shouldPass bool
	}{
		{"Valid", c, testClientAuthzUUID, testUserID, []string{testRoleID}, true},
		{"Unauthenticated client", testClient, testClientAuthzUUID, testUserID, []string{testRoleID}, false},
		{"Missing client UUID", c, "", testUserID, []string{testRoleID}, false},
		{"Missing user ID", c, testClientAuthzUUID, "", []string{testRoleID}, false},
		{"Missing roles", c, testClientAuthzUUID, testUserID, nil, false},
		{"Unknown role", c, testClientAuthzUUID, testUserID, []string{"does-not-exist"}, false},
	}

	for _, tc := range tt {
		t.Run(tc.testcase, func(t *testing.T) {
			roles, err := tc.client.Users.AddClientRoles(ctx, tc.clientUUID, tc.userID, tc.roleIDs)
			if err != nil {
				if tc.shouldPass {
					t.Errorf("error adding user roles - %s", err)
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

func TestUser_RemoveClientRoles(t *testing.T) {
	testClient, err := NewClient(testAuth.BaseURL, testAuth.Realm)
	if err != nil {
		t.Errorf("error creating client - %s", err)
	}

	tt := []struct {
		testcase   string
		client     *Client
		clientUUID string
		userID     string
		roleIDs    []string
		shouldPass bool
	}{
		{"Valid", c, testClientAuthzUUID, testUserID, []string{testRoleID}, true},
		{"Unauthenticated client", testClient, testClientAuthzUUID, testUserID, []string{testRoleID}, false},
		{"Missing client UUID", c, "", testUserID, []string{testRoleID}, false},
		{"Missing user ID", c, testClientAuthzUUID, "", []string{testRoleID}, false},
		{"Missing roles", c, testClientAuthzUUID, testUserID, nil, false},
	}

	for _, tc := range tt {
		t.Run(tc.testcase, func(t *testing.T) {
			roles, err := tc.client.Users.RemoveClientRoles(ctx, tc.clientUUID, tc.userID, tc.roleIDs)
			if err != nil {
				if tc.shouldPass {
					t.Errorf("error removing user roles - %s", err)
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

func TestUser_ListGroups(t *testing.T) {
	testClient, err := NewClient(testAuth.BaseURL, testAuth.Realm)
	if err != nil {
		t.Errorf("error creating client - %s", err)
	}

	tt := []struct {
		testcase   string
		client     *Client
		userID     string
		shouldPass bool
	}{
		{"Valid", c, testUserID, true},
		{"Unauthenticated client", testClient, testUserID, false},
		{"Missing user ID", c, "", false},
		{"Invalid user ID", c, testInvalid, false},
	}

	for _, tc := range tt {
		t.Run(tc.testcase, func(t *testing.T) {
			groups, err := tc.client.Users.ListGroups(ctx, tc.userID)
			if err != nil {
				if tc.shouldPass {
					t.Errorf("error listing user groups - %s", err)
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

func TestUser_AddToGroup(t *testing.T) {
	testClient, err := NewClient(testAuth.BaseURL, testAuth.Realm)
	if err != nil {
		t.Errorf("error creating client - %s", err)
	}

	tt := []struct {
		testcase   string
		client     *Client
		userID     string
		groupID    string
		shouldPass bool
	}{
		{"Valid", c, testUserID, testGroupID, true},
		{"Unauthenticated client", testClient, testUserID, testGroupID, false},
		{"Missing user ID", c, "", testGroupID, false},
		{"Missing group ID", c, testUserID, "", false},
		{"Invalid user ID", c, testInvalid, testGroupID, false},
		{"Invalid group ID", c, testUserID, testInvalid, false},
	}

	for _, tc := range tt {
		t.Run(tc.testcase, func(t *testing.T) {
			err := tc.client.Users.AddToGroup(ctx, tc.userID, tc.groupID)
			if err != nil {
				if tc.shouldPass {
					t.Errorf("error adding user to group - %s", err)
					return
				}
				t.Logf("user not added. This is expected - %s", err)
				return
			}
			if !tc.shouldPass {
				t.Errorf("user added unexpectedly")
				return
			}
			t.Logf("user added to group successfully")
		})
	}
}

func TestUser_RemoveFromGroup(t *testing.T) {
	testClient, err := NewClient(testAuth.BaseURL, testAuth.Realm)
	if err != nil {
		t.Errorf("error creating client - %s", err)
	}

	tt := []struct {
		testcase   string
		client     *Client
		userID     string
		groupID    string
		shouldPass bool
	}{
		{"Valid", c, testUserID, testGroupID, true},
		{"Unauthenticated client", testClient, testUserID, testGroupID, false},
		{"Missing user ID", c, "", testGroupID, false},
		{"Missing group ID", c, testUserID, "", false},
		{"Invalid user ID", c, testInvalid, testGroupID, false},
	}

	for _, tc := range tt {
		t.Run(tc.testcase, func(t *testing.T) {
			err := tc.client.Users.RemoveFromGroup(ctx, tc.userID, tc.groupID)
			if err != nil {
				if tc.shouldPass {
					t.Errorf("error removing user from group - %s", err)
					return
				}
				t.Logf("user not removed. This is expected - %s", err)
				return
			}
			if !tc.shouldPass {
				t.Errorf("user removed unexpectedly")
				return
			}
			t.Logf("user removed from group successfully")
		})
	}
}
