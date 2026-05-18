package keycloak

import (
	"testing"

	"github.com/dsheehan167/go-utils/utils"
)

func TestPolicy_Get(t *testing.T) {
	testClient, err := NewClient(testAuth.BaseURL, testAuth.Realm)
	if err != nil {
		t.Errorf("error creating client - %s", err)
	}

	tt := []struct {
		testcase   string
		client     *Client
		clientUUID string
		policyID   string
		shouldPass bool
	}{
		{"Valid Policy", c, testClientAuthzUUID, testPolicyUUID, true},
		{"Unauthenticated client", testClient, testClientAuthzUUID, testPolicyUUID, false},
		{"Missing Client UUID", c, "", testPolicyUUID, false},
		{"Missing Policy ID", c, testClientAuthzUUID, "", false},
		{"Invalid Policy ID", c, testClientAuthzUUID, "invalid", false},
	}

	for _, tc := range tt {
		t.Run(tc.testcase, func(t *testing.T) {
			policy, err := tc.client.Policies.Get(ctx, tc.clientUUID, tc.policyID)
			if err != nil {
				if tc.shouldPass {
					t.Errorf("error getting policy - %s", err)
					return
				}
				t.Logf("policy not found. This is expected - %s", err)
				return
			}
			if !tc.shouldPass {
				t.Errorf("policy returned unexpectedly: %#v\n", policy)
				return
			}
			t.Logf("policy found successfully: %#v\n", policy.Config)
		})
	}
}

func TestPolicy_List(t *testing.T) {
	testClient, err := NewClient(testAuth.BaseURL, testAuth.Realm)
	if err != nil {
		t.Errorf("error creating client - %s", err)
	}

	tt := []struct {
		testcase   string
		client     *Client
		clientUUID string
		options    ListPoliciesOptions
		shouldPass bool
	}{
		{
			"Valid Client UUID",
			c,
			testClientAuthzUUID,
			ListPoliciesOptions{Pagination: Pagination{First: 1, Max: 10}},
			true,
		},
		{
			"Valid Client UUID - with options",
			c,
			testClientAuthzUUID,
			ListPoliciesOptions{
				Name:             "test-policy",
				Type:             PolicyTypeRole,
				Logic:            PolicyLogicPositive,
				DecisionStrategy: DecisionUnanimous,
			},
			true,
		},
		{"Unauthenticated client", testClient, testClientAuthzUUID, ListPoliciesOptions{}, false},
		{"Missing Client UUID", c, "", ListPoliciesOptions{}, false},
		{"Invalid Client UUID", c, "invalid", ListPoliciesOptions{}, false},
	}

	for _, tc := range tt {
		t.Run(tc.testcase, func(t *testing.T) {
			policies, err := tc.client.Policies.List(ctx, tc.clientUUID, tc.options)
			if err != nil {
				if tc.shouldPass {
					t.Errorf("error listing policies - %s", err)
					return
				}
				t.Logf("policies not listed. This is expected - %s", err)
				return
			}
			if !tc.shouldPass {
				t.Errorf("%d policies listed unexpectedly!", len(policies))
				return
			}
			t.Logf("%d policies listed successfully!", len(policies))
		})
	}
}

func TestPolicy_Update(t *testing.T) {
	testClient, err := NewClient(testAuth.BaseURL, testAuth.Realm)
	if err != nil {
		t.Errorf("error creating client - %s", err)
	}

	bogusType := PolicyType("invalid")
	bogusLogic := PolicyLogic("invalid")
	bogusStrategy := DecisionStrategy("invalid")

	tt := []struct {
		testcase   string
		client     *Client
		clientUUID string
		policyID   string
		options    UpdatePolicyOptions
		shouldPass bool
	}{
		{
			"Valid parameters",
			c,
			testClientAuthzUUID,
			testPolicyUUID,
			UpdatePolicyOptions{Description: utils.String("test description")},
			true,
		},
		{
			"Missing Client UUID",
			c,
			"",
			testPolicyUUID,
			UpdatePolicyOptions{Description: utils.String("test description")},
			false,
		},
		{
			"Missing policy ID",
			c,
			testClientAuthzUUID,
			"",
			UpdatePolicyOptions{Description: utils.String("test description")},
			false,
		},
		{
			"Invalid policy ID",
			c,
			testClientAuthzUUID,
			"invalid",
			UpdatePolicyOptions{Description: utils.String("test description")},
			false,
		},
		{
			"Unauthenticated client",
			testClient,
			testClientAuthzUUID,
			testPolicyUUID,
			UpdatePolicyOptions{Description: utils.String("test description")},
			false,
		},
		{
			"Missing policy name",
			c,
			testClientAuthzUUID,
			testPolicyUUID,
			UpdatePolicyOptions{Name: utils.String("")},
			false,
		},
		{
			"Invalid policy updates",
			c,
			testClientAuthzUUID,
			testPolicyUUID,
			UpdatePolicyOptions{
				Type:             &bogusType,
				Logic:            &bogusLogic,
				DecisionStrategy: &bogusStrategy,
			},
			false,
		},
	}

	for _, tc := range tt {
		t.Run(tc.testcase, func(t *testing.T) {
			policy, err := tc.client.Policies.Update(ctx, tc.clientUUID, tc.policyID, tc.options)
			if err != nil {
				if tc.shouldPass {
					t.Errorf("error updating policy - %s", err)
					return
				}
				t.Logf("policy not updated. This is expected - %s", err)
				return
			}
			if !tc.shouldPass {
				t.Errorf("policy updated unexpectedly! %#v\n", policy)
				return
			}
			t.Logf("policy updated successfully! %#v\n", policy)
		})
	}
}

func TestPolicy_AddRoles(t *testing.T) {
	testClient, err := NewClient(testAuth.BaseURL, testAuth.Realm)
	if err != nil {
		t.Errorf("error creating client - %s", err)
	}

	tt := []struct {
		testcase   string
		client     *Client
		clientUUID string
		policyID   string
		roles      []*PolicyRole
		shouldPass bool
	}{
		{
			"Valid parameters",
			c,
			testClientAuthzUUID,
			testPolicyUUID,
			[]*PolicyRole{{ID: testRoleID}},
			true,
		},
		{
			"Missing Client UUID",
			c,
			"",
			testPolicyUUID,
			[]*PolicyRole{{ID: testRoleID}},
			false,
		},
		{
			"Missing policy ID",
			c,
			testClientAuthzUUID,
			"",
			[]*PolicyRole{{ID: testRoleID}},
			false,
		},
		{"Missing roles", c, testClientAuthzUUID, testPolicyUUID, nil, false},
		{
			"Invalid policy ID",
			c,
			testClientAuthzUUID,
			"invalid",
			[]*PolicyRole{{ID: testRoleID}},
			false,
		},
		{
			"Unauthenticated client",
			testClient,
			testClientAuthzUUID,
			testPolicyUUID,
			[]*PolicyRole{{ID: testRoleID}},
			false,
		},
	}

	for _, tc := range tt {
		t.Run(tc.testcase, func(t *testing.T) {
			policy, err := tc.client.Policies.AddRoles(ctx, tc.clientUUID, tc.policyID, tc.roles)
			if err != nil {
				if tc.shouldPass {
					t.Errorf("error adding policy roles - %s", err)
					return
				}
				t.Logf("policy roles not added. This is expected - %s", err)
				return
			}
			if !tc.shouldPass {
				t.Errorf("policy roles added unexpectedly! %#v\n", policy)
				return
			}
			t.Logf("policy roles added successfully! %#v\n", policy)
		})
	}
}

func TestPolicy_RemoveRoles(t *testing.T) {
	testClient, err := NewClient(testAuth.BaseURL, testAuth.Realm)
	if err != nil {
		t.Errorf("error creating client - %s", err)
	}

	tt := []struct {
		testcase   string
		client     *Client
		clientUUID string
		policyID   string
		roles      []string
		shouldPass bool
	}{
		{"Valid parameters", c, testClientAuthzUUID, testPolicyUUID, []string{testRoleID}, true},
		{"Missing Client UUID", c, "", testPolicyUUID, []string{testRoleID}, false},
		{"Missing policy ID", c, testClientAuthzUUID, "", []string{testRoleID}, false},
		{"Missing roles", c, testClientAuthzUUID, testPolicyUUID, nil, false},
		{"Unauthenticated client", testClient, testClientAuthzUUID, testPolicyUUID, []string{testRoleID}, false},
		{"Invalid policy ID", c, testClientAuthzUUID, "invalid", []string{testRoleID}, false},
	}

	for _, tc := range tt {
		t.Run(tc.testcase, func(t *testing.T) {
			policy, err := tc.client.Policies.RemoveRoles(ctx, tc.clientUUID, tc.policyID, tc.roles)
			if err != nil {
				if tc.shouldPass {
					t.Errorf("error removing policy roles - %s", err)
					return
				}
				t.Logf("policy roles not removed. This is expected - %s", err)
				return
			}
			if !tc.shouldPass {
				t.Errorf("policy roles removed unexpectedly! %#v\n", policy)
				return
			}
			t.Logf("policy roles removed successfully! %#v\n", policy)
		})
	}
}
