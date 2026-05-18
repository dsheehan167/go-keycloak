package keycloak

import (
	"bytes"
	"fmt"
	"net/url"
	"text/template"
)

// OpenID Connect endpoints.
const (
	pathToken  = "/realms/{{.realm}}/protocol/openid-connect/token"
	pathLogout = "/realms/{{.realm}}/protocol/openid-connect/logout"
	pathCerts  = "/realms/{{.realm}}/protocol/openid-connect/certs"
)

// Admin REST endpoints.
const (
	pathRoleByID      = "/admin/realms/{{.realm}}/roles-by-id/{{.role}}"
	pathClientRole    = "/admin/realms/{{.realm}}/clients/{{.clientUUID}}/roles/{{.role}}"
	pathClientRoles   = "/admin/realms/{{.realm}}/clients/{{.clientUUID}}/roles"
	pathClientRoleUsr = "/admin/realms/{{.realm}}/clients/{{.clientUUID}}/roles/{{.role}}/users"
	pathClientRoleGrp = "/admin/realms/{{.realm}}/clients/{{.clientUUID}}/roles/{{.role}}/groups"

	pathClientPolicies   = "/admin/realms/{{.realm}}/clients/{{.clientUUID}}/authz/resource-server/policy"
	pathClientPolicy     = "/admin/realms/{{.realm}}/clients/{{.clientUUID}}/authz/resource-server/policy/{{.policy}}"
	pathClientPolicyRole = "/admin/realms/{{.realm}}/clients/{{.clientUUID}}/authz/resource-server/policy/role/{{.policy}}"

	pathUsers                  = "/admin/realms/{{.realm}}/users"
	pathUser                   = "/admin/realms/{{.realm}}/users/{{.user}}"
	pathUserClientRoleMappings = "/admin/realms/{{.realm}}/users/{{.user}}/role-mappings/clients/{{.clientUUID}}"
	pathUserGroupMemberships   = "/admin/realms/{{.realm}}/users/{{.user}}/groups"
	pathUserGroupMembership    = "/admin/realms/{{.realm}}/users/{{.user}}/groups/{{.group}}"

	pathGroups                  = "/admin/realms/{{.realm}}/groups"
	pathGroup                   = "/admin/realms/{{.realm}}/groups/{{.group}}"
	pathGroupClientRoleMappings = "/admin/realms/{{.realm}}/groups/{{.group}}/role-mappings/clients/{{.clientUUID}}"
	pathGroupMembers            = "/admin/realms/{{.realm}}/groups/{{.group}}/members"
)

// Path parameter names used as keys in requestSpec.pathParams.
const (
	paramRealm      = "realm"
	paramClientUUID = "clientUUID"
	paramRole       = "role"
	paramPolicy     = "policy"
	paramUser       = "user"
	paramGroup      = "group"
)

// Query parameter names accepted by Keycloak's REST endpoints.
const (
	queryFirst               = "first"
	queryMax                 = "max"
	querySearch              = "search"
	queryBriefRepresentation = "briefRepresentation"
	queryEnabled             = "enabled"
	queryName                = "name"
	queryType                = "type"
	queryLogic               = "logic"
	queryDecisionStrategy    = "decisionStrategy"
	queryPermission          = "permission"
)

// buildEndpoint produces a request URI from a path template, path-param
// substitutions, and query parameters. Placeholders use text/template's
// {{.name}} syntax; a missing key returns an error so a bad call is
// caught before hitting the network.
func buildEndpoint(pathTmpl string, pathParams map[string]string, query url.Values) (string, error) {
	t, err := template.New("path").Option("missingkey=error").Parse(pathTmpl)
	if err != nil {
		return "", fmt.Errorf("parse path template: %w", err)
	}
	var buf bytes.Buffer
	if err := t.Execute(&buf, pathParams); err != nil {
		return "", fmt.Errorf("expand path template: %w", err)
	}
	uri := buf.String()
	if len(query) > 0 {
		uri += "?" + query.Encode()
	}
	return uri, nil
}
