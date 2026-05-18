package keycloak

import (
	"errors"
	"net/http"
	"strings"
	"testing"
)

func TestErrors_Required(t *testing.T) {
	tt := []struct {
		testcase   string
		name       string
		value      string
		shouldPass bool
		wantSubstr string
	}{
		{"Value present", "clientUUID", "abc", true, ""},
		{"Value empty", "clientUUID", "", false, "clientUUID is required"},
	}

	for _, tc := range tt {
		t.Run(tc.testcase, func(t *testing.T) {
			err := required(tc.name, tc.value)
			if err != nil {
				if tc.shouldPass {
					t.Errorf("unexpected validation error - %s", err)
					return
				}
				if !strings.Contains(err.Error(), tc.wantSubstr) {
					t.Errorf("error = %q, want substring %q", err.Error(), tc.wantSubstr)
					return
				}
				t.Logf("rejected as expected: %s", err)
				return
			}
			if !tc.shouldPass {
				t.Errorf("expected validation error but got none")
				return
			}
			t.Logf("value present")
		})
	}
}

func TestErrors_RequiredWithJoin(t *testing.T) {
	// Verify the documented composition idiom: errors.Join short-circuits
	// to nil when every required field is set, and aggregates messages
	// from multiple missing fields into a single error.
	tt := []struct {
		testcase   string
		clientUUID string
		userID     string
		shouldPass bool
		wantSubstr []string
	}{
		{"All present", "cu", "u", true, nil},
		{"One missing", "cu", "", false, []string{"userID is required"}},
		{"All missing", "", "", false, []string{"clientUUID is required", "userID is required"}},
	}

	for _, tc := range tt {
		t.Run(tc.testcase, func(t *testing.T) {
			err := errors.Join(
				required("clientUUID", tc.clientUUID),
				required("userID", tc.userID),
			)
			if err != nil {
				if tc.shouldPass {
					t.Errorf("unexpected error - %s", err)
					return
				}
				for _, want := range tc.wantSubstr {
					if !strings.Contains(err.Error(), want) {
						t.Errorf("error = %q, missing substring %q", err.Error(), want)
						return
					}
				}
				t.Logf("rejected as expected: %s", err)
				return
			}
			if !tc.shouldPass {
				t.Errorf("expected error but got none")
				return
			}
			t.Logf("all fields present")
		})
	}
}

func TestErrors_ErrNoAccessToken(t *testing.T) {
	// Verify that the sentinel is matchable via errors.Is. This is part
	// of the package's public contract (callers may want to detect a
	// missing token and trigger a refresh).
	unauthClient, err := NewClient(testAuth.BaseURL, testAuth.Realm)
	if err != nil {
		t.Fatalf("error creating client - %s", err)
	}

	tt := []struct {
		testcase string
		call     func() error
		wantIs   bool
	}{
		{
			"requireAuth on unauthenticated client returns ErrNoAccessToken",
			func() error { return unauthClient.requireAuth() },
			true,
		},
		{
			"Service call propagates ErrNoAccessToken via errors.Is",
			func() error {
				_, err := unauthClient.Users.Get(ctx, testUserID)
				return err
			},
			true,
		},
		{
			"Authenticated client does not produce ErrNoAccessToken",
			func() error { return c.requireAuth() },
			false,
		},
	}

	for _, tc := range tt {
		t.Run(tc.testcase, func(t *testing.T) {
			got := errors.Is(tc.call(), ErrNoAccessToken)
			if got != tc.wantIs {
				t.Errorf("errors.Is(_, ErrNoAccessToken) = %v, want %v", got, tc.wantIs)
				return
			}
			t.Logf("errors.Is returned %v", got)
		})
	}
}

func TestErrors_ParseError(t *testing.T) {
	tt := []struct {
		testcase    string
		status      int
		body        string
		wantMessage string
		wantCode    string
	}{
		{
			"Prefers errorMessage",
			http.StatusBadRequest,
			`{"error":"bad","errorMessage":"detail","error_description":"long"}`,
			"detail", "bad",
		},
		{
			"Falls back to error_description",
			http.StatusBadRequest,
			`{"error":"bad","error_description":"long"}`,
			"long", "bad",
		},
		{
			"Falls back to error code when no message",
			http.StatusBadRequest,
			`{"error":"only_code"}`,
			"", "only_code",
		},
		{
			"Non-JSON body preserves status and raw body",
			http.StatusInternalServerError,
			`plain garbage`,
			"", "",
		},
	}

	for _, tc := range tt {
		t.Run(tc.testcase, func(t *testing.T) {
			err := parseError(tc.status, []byte(tc.body))
			var ke *Error
			if !errors.As(err, &ke) {
				t.Errorf("expected *Error, got %T", err)
				return
			}
			if ke.StatusCode != tc.status {
				t.Errorf("StatusCode = %d, want %d", ke.StatusCode, tc.status)
				return
			}
			if ke.Message != tc.wantMessage {
				t.Errorf("Message = %q, want %q", ke.Message, tc.wantMessage)
				return
			}
			if ke.Code != tc.wantCode {
				t.Errorf("Code = %q, want %q", ke.Code, tc.wantCode)
				return
			}
			t.Logf("parsed successfully: %s", ke)
		})
	}
}

func TestErrors_Format(t *testing.T) {
	tt := []struct {
		testcase string
		err      *Error
		want     []string
	}{
		{"With message", &Error{StatusCode: 404, Message: "missing"}, []string{"404", "missing"}},
		{"With code only", &Error{StatusCode: 401, Code: "invalid_grant"}, []string{"401", "invalid_grant"}},
		{"Status only", &Error{StatusCode: 500}, []string{"500"}},
	}
	for _, tc := range tt {
		t.Run(tc.testcase, func(t *testing.T) {
			s := tc.err.Error()
			for _, sub := range tc.want {
				if !strings.Contains(s, sub) {
					t.Errorf("Error() = %q, missing %q", s, sub)
					return
				}
			}
			t.Logf("formatted: %s", s)
		})
	}
}