package keycloak

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
)

// The test suite uses a single httptest.Server backing the shared `c`
// client, mirroring the legacy pattern where every test reused one
// authenticated *Connection. "invalid" is a sentinel value that the
// mock handlers map to a 404 response, so a test case with an
// `*Invalid*` ID produces the same error behaviour as a real call
// against a Keycloak realm that lacks the resource.
const (
	testRealm           = "test-realm"
	testToken           = "test-access-token"
	testInvalid         = "invalid"
	testClientAuthzUUID = "client-authz-uuid"
	testPolicyUUID      = "policy-uuid"
	testRoleID          = "role-uuid"
	testRoleName        = "test-role"
	testUserID          = "user-uuid"
	testUsername        = "alice"
	testGroupID         = "group-uuid"
	testGroupName       = "test-group"
	testAudience        = "test-audience"
)

// testAuthConfig stands in for the legacy testAuth.Config struct that was
// fed to NewConnection; here it just holds the values needed to build a
// second client via NewClient(testAuth.BaseURL, testAuth.Realm).
type testAuthConfig struct {
	BaseURL string
	Realm   string
}

var (
	ctx      = context.Background()
	c        *Client        // authenticated client — used in every "Valid" test case
	testAuth testAuthConfig // fed to NewClient(...) to produce the unauthenticated client per test
)

func TestMain(m *testing.M) {
	srv := httptest.NewServer(testMux())
	defer srv.Close()

	testAuth = testAuthConfig{BaseURL: srv.URL, Realm: testRealm}

	var err error
	c, err = NewClient(srv.URL, testRealm, WithAccessToken(testToken))
	if err != nil {
		fmt.Fprintln(os.Stderr, "setup: NewClient:", err)
		os.Exit(1)
	}
	os.Exit(m.Run())
}

// testMux wires up enough routes for every endpoint touched by the test
// suite. Handlers return 404 when any path segment equals "invalid" so
// that `Invalid X` table cases produce the expected error.
func testMux() *http.ServeMux {
	mux := http.NewServeMux()

	// OIDC.
	mux.HandleFunc("POST /realms/{realm}/protocol/openid-connect/token", handleTokenOrPermissions)
	mux.HandleFunc("POST /realms/{realm}/protocol/openid-connect/logout", handleNoContent)
	mux.HandleFunc("GET /realms/{realm}/protocol/openid-connect/certs", handleCerts)

	// Realm roles.
	mux.HandleFunc("GET /admin/realms/{realm}/roles-by-id/{role}", handleGetRoleByID)

	// Client roles.
	mux.HandleFunc("GET /admin/realms/{realm}/clients/{clientUUID}/roles", handleListClientRoles)
	mux.HandleFunc("POST /admin/realms/{realm}/clients/{clientUUID}/roles", handleCreateClientRole)
	mux.HandleFunc("GET /admin/realms/{realm}/clients/{clientUUID}/roles/{role}", handleGetClientRole)
	mux.HandleFunc("PUT /admin/realms/{realm}/clients/{clientUUID}/roles/{role}", handleNoContentPath)
	mux.HandleFunc("DELETE /admin/realms/{realm}/clients/{clientUUID}/roles/{role}", handleNoContentPath)
	mux.HandleFunc("GET /admin/realms/{realm}/clients/{clientUUID}/roles/{role}/users", handleListClientRoleUsers)
	mux.HandleFunc("GET /admin/realms/{realm}/clients/{clientUUID}/roles/{role}/groups", handleListClientRoleGroups)

	// Policies.
	mux.HandleFunc("GET /admin/realms/{realm}/clients/{clientUUID}/authz/resource-server/policy", handleListPolicies)
	mux.HandleFunc("GET /admin/realms/{realm}/clients/{clientUUID}/authz/resource-server/policy/{policy}", handleGetPolicy)
	mux.HandleFunc("PUT /admin/realms/{realm}/clients/{clientUUID}/authz/resource-server/policy/role/{policy}", handleNoContentPath)

	// Users.
	mux.HandleFunc("GET /admin/realms/{realm}/users", handleListUsers)
	mux.HandleFunc("POST /admin/realms/{realm}/users", handleCreateUser)
	mux.HandleFunc("GET /admin/realms/{realm}/users/{user}", handleGetUser)
	mux.HandleFunc("PUT /admin/realms/{realm}/users/{user}", handleNoContentPath)
	mux.HandleFunc("GET /admin/realms/{realm}/users/{user}/role-mappings/clients/{clientUUID}", handleListUserClientRoles)
	mux.HandleFunc("POST /admin/realms/{realm}/users/{user}/role-mappings/clients/{clientUUID}", handleNoContentPath)
	mux.HandleFunc("DELETE /admin/realms/{realm}/users/{user}/role-mappings/clients/{clientUUID}", handleNoContentPath)
	mux.HandleFunc("GET /admin/realms/{realm}/users/{user}/groups", handleListUserGroups)
	mux.HandleFunc("PUT /admin/realms/{realm}/users/{user}/groups/{group}", handleNoContentPath)
	mux.HandleFunc("DELETE /admin/realms/{realm}/users/{user}/groups/{group}", handleNoContentPath)

	// Groups.
	mux.HandleFunc("GET /admin/realms/{realm}/groups", handleListGroups)
	mux.HandleFunc("POST /admin/realms/{realm}/groups", handleCreateGroup)
	mux.HandleFunc("GET /admin/realms/{realm}/groups/{group}", handleGetGroup)
	mux.HandleFunc("PUT /admin/realms/{realm}/groups/{group}", handleNoContentPath)
	mux.HandleFunc("DELETE /admin/realms/{realm}/groups/{group}", handleNoContentPath)
	mux.HandleFunc("GET /admin/realms/{realm}/groups/{group}/members", handleListGroupMembers)
	mux.HandleFunc("GET /admin/realms/{realm}/groups/{group}/role-mappings/clients/{clientUUID}", handleListGroupClientRoles)
	mux.HandleFunc("POST /admin/realms/{realm}/groups/{group}/role-mappings/clients/{clientUUID}", handleNoContentPath)
	mux.HandleFunc("DELETE /admin/realms/{realm}/groups/{group}/role-mappings/clients/{clientUUID}", handleNoContentPath)

	return mux
}

// invalid404 writes a 404 response and returns true when any of vals
// contains the "invalid" sentinel. Used by every path handler to
// produce a realistic "not found" for `Invalid X` test cases.
func invalid404(w http.ResponseWriter, vals ...string) bool {
	for _, v := range vals {
		if strings.Contains(v, "invalid") {
			http.Error(w, `{"error":"not_found","errorMessage":"not found"}`, http.StatusNotFound)
			return true
		}
	}
	return false
}

func writeJSON(w http.ResponseWriter, body string) {
	w.Header().Set("Content-Type", "application/json")
	_, _ = io.WriteString(w, body)
}

func handleNoContent(w http.ResponseWriter, _ *http.Request) {
	w.WriteHeader(http.StatusNoContent)
}

// handleNoContentPath is the mutation handler used by every route that
// embeds {user}, {group}, {role}, {policy}, or {clientUUID} in the path
// and returns 204 on success.
func handleNoContentPath(w http.ResponseWriter, r *http.Request) {
	if invalid404(w,
		r.PathValue("user"),
		r.PathValue("group"),
		r.PathValue("role"),
		r.PathValue("policy"),
		r.PathValue("clientUUID"),
	) {
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// --- OIDC handlers ---

func handleTokenOrPermissions(w http.ResponseWriter, r *http.Request) {
	_ = r.ParseForm()
	if r.Form.Get("response_mode") == responseModePermissions {
		writeJSON(w, `[{"scopes":["read"],"rsid":"r1","rsname":"resource.test"}]`)
		return
	}
	writeJSON(w, `{
		"access_token":"AT","refresh_token":"RT",
		"expires_in":300,"refresh_expires_in":1800,
		"token_type":"Bearer","session_state":"sess","scope":"openid"
	}`)
}

func handleCerts(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, `{"keys":[{"kid":"k1","kty":"RSA","alg":"RS256","use":"sig","n":"NN","e":"AQAB"}]}`)
}

// --- Roles handlers ---

func handleGetRoleByID(w http.ResponseWriter, r *http.Request) {
	role := r.PathValue("role")
	if invalid404(w, role) {
		return
	}
	writeJSON(w, fmt.Sprintf(`{"id":%q,"name":%q}`, role, testRoleName))
}

func handleListClientRoles(w http.ResponseWriter, r *http.Request) {
	if invalid404(w, r.PathValue("clientUUID")) {
		return
	}
	writeJSON(w, fmt.Sprintf(`[{"id":%q,"name":%q,"clientRole":true}]`, testRoleID, testRoleName))
}

func handleCreateClientRole(w http.ResponseWriter, r *http.Request) {
	if invalid404(w, r.PathValue("clientUUID")) {
		return
	}
	w.WriteHeader(http.StatusCreated)
}

func handleGetClientRole(w http.ResponseWriter, r *http.Request) {
	role := r.PathValue("role")
	cu := r.PathValue("clientUUID")
	if invalid404(w, role, cu) {
		return
	}
	writeJSON(w, fmt.Sprintf(`{"id":%q,"name":%q,"clientRole":true}`, testRoleID, role))
}

func handleListClientRoleUsers(w http.ResponseWriter, r *http.Request) {
	if invalid404(w, r.PathValue("role"), r.PathValue("clientUUID")) {
		return
	}
	writeJSON(w, fmt.Sprintf(`[{"id":%q,"username":"alice"}]`, testUserID))
}

func handleListClientRoleGroups(w http.ResponseWriter, r *http.Request) {
	if invalid404(w, r.PathValue("role"), r.PathValue("clientUUID")) {
		return
	}
	writeJSON(w, fmt.Sprintf(`[{"id":%q,"name":"admins"}]`, testGroupID))
}

// --- Policy handlers ---

func handleGetPolicy(w http.ResponseWriter, r *http.Request) {
	pid := r.PathValue("policy")
	cu := r.PathValue("clientUUID")
	if invalid404(w, pid, cu) {
		return
	}
	// Keycloak returns Config.Roles as a JSON-encoded string inside the
	// outer JSON, so build the inner value via json.Marshal to get the
	// escaping right.
	innerRoles, _ := json.Marshal([]map[string]any{{"id": testRoleID, "required": true}})
	body, _ := json.Marshal(map[string]any{
		"id":               pid,
		"name":             "test-policy",
		"description":      "old",
		"type":             "role",
		"logic":            "POSITIVE",
		"decisionStrategy": "UNANIMOUS",
		"config":           map[string]any{"roles": string(innerRoles)},
	})
	writeJSON(w, string(body))
}

func handleListPolicies(w http.ResponseWriter, r *http.Request) {
	if invalid404(w, r.PathValue("clientUUID")) {
		return
	}
	writeJSON(w, fmt.Sprintf(`[{"id":%q,"name":"test-policy","type":"role","logic":"POSITIVE","decisionStrategy":"UNANIMOUS"}]`, testPolicyUUID))
}

// --- User handlers ---

func handleGetUser(w http.ResponseWriter, r *http.Request) {
	u := r.PathValue("user")
	if invalid404(w, u) {
		return
	}
	writeJSON(w, fmt.Sprintf(`{"id":%q,"username":"alice","enabled":true}`, u))
}

func handleListUsers(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, fmt.Sprintf(`[{"id":%q,"username":"alice"}]`, testUserID))
}

func handleCreateUser(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Location", fmt.Sprintf("/admin/realms/%s/users/%s", testRealm, testUserID))
	w.WriteHeader(http.StatusCreated)
}

func handleListUserClientRoles(w http.ResponseWriter, r *http.Request) {
	if invalid404(w, r.PathValue("user"), r.PathValue("clientUUID")) {
		return
	}
	writeJSON(w, fmt.Sprintf(`[{"id":%q,"name":%q}]`, testRoleID, testRoleName))
}

func handleListUserGroups(w http.ResponseWriter, r *http.Request) {
	if invalid404(w, r.PathValue("user")) {
		return
	}
	writeJSON(w, fmt.Sprintf(`[{"id":%q,"name":"admins"}]`, testGroupID))
}

// --- Group handlers ---

func handleGetGroup(w http.ResponseWriter, r *http.Request) {
	g := r.PathValue("group")
	if invalid404(w, g) {
		return
	}
	writeJSON(w, fmt.Sprintf(`{"id":%q,"name":"admins","path":"/admins"}`, g))
}

func handleListGroups(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, fmt.Sprintf(`[{"id":%q,"name":"admins"}]`, testGroupID))
}

func handleCreateGroup(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Location", fmt.Sprintf("/admin/realms/%s/groups/%s", testRealm, testGroupID))
	w.WriteHeader(http.StatusCreated)
}

func handleListGroupMembers(w http.ResponseWriter, r *http.Request) {
	if invalid404(w, r.PathValue("group")) {
		return
	}
	writeJSON(w, fmt.Sprintf(`[{"id":%q,"username":"alice"}]`, testUserID))
}

func handleListGroupClientRoles(w http.ResponseWriter, r *http.Request) {
	if invalid404(w, r.PathValue("group"), r.PathValue("clientUUID")) {
		return
	}
	writeJSON(w, fmt.Sprintf(`[{"id":%q,"name":%q}]`, testRoleID, testRoleName))
}
