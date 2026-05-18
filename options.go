package keycloak

import (
	"net/url"
	"strconv"
)

// Pagination is the common subset of query parameters shared by all list
// endpoints. Embed it in option structs that need pagination.
type Pagination struct {
	First uint64 // index of the first item to return (0 = from the start)
	Max   uint64 // maximum number of items to return (0 = server default)
}

func (p Pagination) apply(q url.Values) {
	if p.First != 0 {
		q.Set(queryFirst, strconv.FormatUint(p.First, 10))
	}
	if p.Max != 0 {
		q.Set(queryMax, strconv.FormatUint(p.Max, 10))
	}
}

// coalesce returns *ptr when ptr is non-nil, otherwise fallback. Generic
// replacement for the type-specific chooseStr helper in the legacy client.
func coalesce[T any](ptr *T, fallback T) T {
	if ptr == nil {
		return fallback
	}
	return *ptr
}
