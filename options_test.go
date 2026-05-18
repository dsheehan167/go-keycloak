package keycloak

import (
	"net/url"
	"testing"
)

func TestOptions_PaginationApply(t *testing.T) {
	tt := []struct {
		testcase string
		page     Pagination
		want     url.Values
	}{
		{"Zero values omitted", Pagination{}, url.Values{}},
		{"First only", Pagination{First: 5}, url.Values{"first": {"5"}}},
		{"Max only", Pagination{Max: 20}, url.Values{"max": {"20"}}},
		{"Both", Pagination{First: 5, Max: 20}, url.Values{"first": {"5"}, "max": {"20"}}},
	}

	for _, tc := range tt {
		t.Run(tc.testcase, func(t *testing.T) {
			q := url.Values{}
			tc.page.apply(q)
			if q.Encode() != tc.want.Encode() {
				t.Errorf("apply = %v, want %v", q, tc.want)
				return
			}
			t.Logf("applied: %v", q)
		})
	}
}

func TestOptions_Coalesce(t *testing.T) {
	s := "x"
	n := 5
	tt := []struct {
		testcase string
		got      string
		want     string
	}{
		{"Pointer takes precedence", coalesce(&s, "fallback"), "x"},
		{"Nil falls back", coalesce[string](nil, "fallback"), "fallback"},
	}
	for _, tc := range tt {
		t.Run(tc.testcase, func(t *testing.T) {
			if tc.got != tc.want {
				t.Errorf("got %q, want %q", tc.got, tc.want)
				return
			}
			t.Logf("coalesced to %q", tc.got)
		})
	}
	t.Run("Works for non-string types", func(t *testing.T) {
		if coalesce(&n, 99) != 5 {
			t.Errorf("int coalesce failed")
			return
		}
		t.Logf("int coalesce OK")
	})
}

