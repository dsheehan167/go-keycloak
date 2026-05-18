package keycloak

import "fmt"

// Error is the structured error returned by the Keycloak server. Callers
// can branch on the HTTP status by using errors.As to retrieve the
// *Error directly:
//
//	var kc *keycloak.Error
//	if errors.As(err, &kc) && kc.StatusCode == http.StatusNotFound { ... }
type Error struct {
	// StatusCode is the HTTP status returned by Keycloak.
	StatusCode int
	// Code is the short "error" identifier returned in the error body (e.g. "invalid_grant").
	Code string
	// Message is the human readable message — populated from the response
	// body's "errorMessage" field when present, otherwise "error_description"
	// or "error".
	Message string
	// Body is the raw response body, useful for debugging unexpected payloads.
	Body []byte
}

func (e *Error) Error() string {
	detail := e.Message
	if detail == "" {
		detail = e.Code
	}
	if detail == "" {
		return fmt.Sprintf("HTTP %d", e.StatusCode)
	}
	return fmt.Sprintf("HTTP %d: %s", e.StatusCode, detail)
}

// required returns an error when value is empty. Compose multiple checks
// with errors.Join — nil entries are skipped, and the join short-circuits
// to nil when every field is set:
//
//	if err := errors.Join(
//	    required("clientUUID", clientUUID),
//	    required("groupID", groupID),
//	); err != nil {
//	    return nil, err
//	}
func required(name, value string) error {
	if value == "" {
		return fmt.Errorf("%s is required", name)
	}
	return nil
}
