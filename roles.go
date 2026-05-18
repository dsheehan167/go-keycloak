package keycloak

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
)

// Role models a Keycloak client or realm role.
type Role struct {
	ID          string              `json:"id,omitempty"`
	Name        string              `json:"name,omitempty"`
	Description string              `json:"description,omitempty"`
	Composite   bool                `json:"composite,omitempty"`
	ClientRole  bool                `json:"clientRole,omitempty"`
	ContainerID string              `json:"containerId,omitempty"`
	Attributes  map[string][]string `json:"attributes,omitempty"`
}

// ListClientRolesOptions filters the result of RolesService.ListClientRoles.
type ListClientRolesOptions struct {
	Pagination
	// BriefRepresentation requests a slimmer payload from the server. The
	// legacy client exposed the inverted DetailedRepresentation; the natural
	// boolean is used here.
	BriefRepresentation bool
	Search              string
}

func (o ListClientRolesOptions) query() url.Values {
	q := url.Values{}
	o.Pagination.apply(q)
	if o.BriefRepresentation {
		q.Set(queryBriefRepresentation, "true")
	}
	if o.Search != "" {
		q.Set(querySearch, o.Search)
	}
	return q
}

// ListRoleMembersOptions paginates ListClientRoleUsers and ListClientRoleGroups.
type ListRoleMembersOptions struct {
	Pagination
}

func (o ListRoleMembersOptions) query() url.Values {
	q := url.Values{}
	o.Pagination.apply(q)
	return q
}

// UpdateClientRoleOptions carries the writable fields of a role. Nil
// pointer fields are preserved from the existing role on the server.
type UpdateClientRoleOptions struct {
	Name        *string
	Description *string
	Attributes  map[string][]string
}

// CreateClientRoleOptions describes a new role under a client.
type CreateClientRoleOptions struct {
	Name        string              `json:"name"`
	Description string              `json:"description,omitempty"`
	Attributes  map[string][]string `json:"attributes,omitempty"`
}

func (o CreateClientRoleOptions) validate() error {
	return required("name", o.Name)
}

// RolesService groups operations on client and realm roles.
type RolesService struct{ client *Client }

// Get fetches a realm-scoped role by its UUID via the roles-by-id
// endpoint.
func (s *RolesService) Get(ctx context.Context, roleID string) (*Role, error) {
	if err := s.client.requireAuth(); err != nil {
		return nil, err
	}
	if err := required("roleID", roleID); err != nil {
		return nil, err
	}
	res, err := s.client.do(ctx, requestSpec{
		method:     http.MethodGet,
		endpoint:       pathRoleByID,
		pathParams: map[string]string{paramRealm: s.client.realm, paramRole: roleID},
	})
	if err != nil {
		return nil, err
	}
	var role Role
	if err := json.Unmarshal(res.body, &role); err != nil {
		return nil, fmt.Errorf("decode response: %w", err)
	}
	return &role, nil
}

// GetClientRole fetches a role by name under a client.
//
// clientUUID is the internal id of the client (not its client_id).
func (s *RolesService) GetClientRole(ctx context.Context, clientUUID, roleName string) (*Role, error) {
	if err := s.client.requireAuth(); err != nil {
		return nil, err
	}
	if err := errors.Join(
		required("clientUUID", clientUUID),
		required("roleName", roleName),
	); err != nil {
		return nil, err
	}
	res, err := s.client.do(ctx, requestSpec{
		method:     http.MethodGet,
		endpoint:       pathClientRole,
		pathParams: map[string]string{paramRealm: s.client.realm, paramClientUUID: clientUUID, paramRole: roleName},
	})
	if err != nil {
		return nil, err
	}
	var role Role
	if err := json.Unmarshal(res.body, &role); err != nil {
		return nil, fmt.Errorf("decode response: %w", err)
	}
	return &role, nil
}

// ListClientRoles returns roles defined under a client.
func (s *RolesService) ListClientRoles(ctx context.Context, clientUUID string, opts ListClientRolesOptions) ([]*Role, error) {
	if err := s.client.requireAuth(); err != nil {
		return nil, err
	}
	if err := required("clientUUID", clientUUID); err != nil {
		return nil, err
	}
	res, err := s.client.do(ctx, requestSpec{
		method:     http.MethodGet,
		endpoint:       pathClientRoles,
		pathParams: map[string]string{paramRealm: s.client.realm, paramClientUUID: clientUUID},
		query:      opts.query(),
	})
	if err != nil {
		return nil, err
	}
	var roles []*Role
	if err := json.Unmarshal(res.body, &roles); err != nil {
		return nil, fmt.Errorf("decode response: %w", err)
	}
	return roles, nil
}

// CreateClientRole creates a role under a client. Keycloak responds with
// 201 and no body, so the freshly created role is fetched and returned.
func (s *RolesService) CreateClientRole(ctx context.Context, clientUUID string, opts CreateClientRoleOptions) (*Role, error) {
	if err := s.client.requireAuth(); err != nil {
		return nil, err
	}
	if err := required("clientUUID", clientUUID); err != nil {
		return nil, err
	}
	if err := opts.validate(); err != nil {
		return nil, err
	}
	reqBody, err := json.Marshal(opts)
	if err != nil {
		return nil, fmt.Errorf("marshal create role: %w", err)
	}
	if _, err := s.client.do(ctx, requestSpec{
		method:      http.MethodPost,
		endpoint:        pathClientRoles,
		pathParams:  map[string]string{paramRealm: s.client.realm, paramClientUUID: clientUUID},
		body:        reqBody,
		contentType: contentTypeJSON,
	}); err != nil {
		return nil, err
	}
	return s.GetClientRole(ctx, clientUUID, opts.Name)
}

// UpdateClientRole updates a client role. Nil fields in opts keep their
// existing value; non-nil fields overwrite.
func (s *RolesService) UpdateClientRole(ctx context.Context, clientUUID, roleName string, opts UpdateClientRoleOptions) (*Role, error) {
	if err := s.client.requireAuth(); err != nil {
		return nil, err
	}
	if err := errors.Join(
		required("clientUUID", clientUUID),
		required("roleName", roleName),
	); err != nil {
		return nil, err
	}
	existing, err := s.GetClientRole(ctx, clientUUID, roleName)
	if err != nil {
		return nil, fmt.Errorf("read role before update: %w", err)
	}
	merged := struct {
		Name        string              `json:"name"`
		Description string              `json:"description"`
		Attributes  map[string][]string `json:"attributes,omitempty"`
	}{
		Name:        coalesce(opts.Name, existing.Name),
		Description: coalesce(opts.Description, existing.Description),
		Attributes:  opts.Attributes,
	}
	reqBody, err := json.Marshal(merged)
	if err != nil {
		return nil, fmt.Errorf("marshal update role: %w", err)
	}
	if _, err := s.client.do(ctx, requestSpec{
		method:      http.MethodPut,
		endpoint:        pathClientRole,
		pathParams:  map[string]string{paramRealm: s.client.realm, paramClientUUID: clientUUID, paramRole: existing.Name},
		body:        reqBody,
		contentType: contentTypeJSON,
	}); err != nil {
		return nil, err
	}
	return s.Get(ctx, existing.ID)
}

// DeleteClientRole removes a client role by name.
func (s *RolesService) DeleteClientRole(ctx context.Context, clientUUID, roleName string) error {
	if err := s.client.requireAuth(); err != nil {
		return err
	}
	if err := errors.Join(
		required("clientUUID", clientUUID),
		required("roleName", roleName),
	); err != nil {
		return err
	}
	_, err := s.client.do(ctx, requestSpec{
		method:     http.MethodDelete,
		endpoint:       pathClientRole,
		pathParams: map[string]string{paramRealm: s.client.realm, paramClientUUID: clientUUID, paramRole: roleName},
	})
	return err
}

// ListClientRoleUsers returns the users carrying a given client role.
func (s *RolesService) ListClientRoleUsers(ctx context.Context, clientUUID, roleName string, opts ListRoleMembersOptions) ([]*User, error) {
	if err := s.client.requireAuth(); err != nil {
		return nil, err
	}
	if err := errors.Join(
		required("clientUUID", clientUUID),
		required("roleName", roleName),
	); err != nil {
		return nil, err
	}
	res, err := s.client.do(ctx, requestSpec{
		method:     http.MethodGet,
		endpoint:       pathClientRoleUsr,
		pathParams: map[string]string{paramRealm: s.client.realm, paramClientUUID: clientUUID, paramRole: roleName},
		query:      opts.query(),
	})
	if err != nil {
		return nil, err
	}
	var users []*User
	if err := json.Unmarshal(res.body, &users); err != nil {
		return nil, fmt.Errorf("decode response: %w", err)
	}
	return users, nil
}

// ListClientRoleGroups returns the groups carrying a given client role.
func (s *RolesService) ListClientRoleGroups(ctx context.Context, clientUUID, roleName string, opts ListRoleMembersOptions) ([]*Group, error) {
	if err := s.client.requireAuth(); err != nil {
		return nil, err
	}
	if err := errors.Join(
		required("clientUUID", clientUUID),
		required("roleName", roleName),
	); err != nil {
		return nil, err
	}
	res, err := s.client.do(ctx, requestSpec{
		method:     http.MethodGet,
		endpoint:       pathClientRoleGrp,
		pathParams: map[string]string{paramRealm: s.client.realm, paramClientUUID: clientUUID, paramRole: roleName},
		query:      opts.query(),
	})
	if err != nil {
		return nil, err
	}
	var groups []*Group
	if err := json.Unmarshal(res.body, &groups); err != nil {
		return nil, fmt.Errorf("decode response: %w", err)
	}
	return groups, nil
}

// resolveRolesForBody looks up the {id, name} tuples Keycloak requires
// when assigning or unassigning roles. It searches roles for each id in
// roleIDs.
func resolveRolesForBody(roles []*Role, roleIDs []string) ([]byte, error) {
	out := make([]*Role, 0, len(roleIDs))
	for _, id := range roleIDs {
		var match *Role
		for _, r := range roles {
			if r.ID == id {
				match = r
				break
			}
		}
		if match == nil {
			return nil, fmt.Errorf("role %q not found", id)
		}
		out = append(out, &Role{ID: match.ID, Name: match.Name})
	}
	return json.Marshal(out)
}
