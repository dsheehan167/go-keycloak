package keycloak

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"path"
)

// Group models a Keycloak group.
type Group struct {
	ID            string              `json:"id"`
	Name          string              `json:"name"`
	Path          string              `json:"path"`
	ClientRoles   map[string][]string `json:"clientRoles,omitempty"`
	SubGroupCount int                 `json:"subGroupCount,omitempty"`
}

// ListGroupsOptions filters the result of GroupsService.List.
type ListGroupsOptions struct {
	Pagination
	BriefRepresentation bool
	Search              string
}

func (o ListGroupsOptions) query() url.Values {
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

// ListGroupMembersOptions paginates GroupsService.ListMembers.
type ListGroupMembersOptions struct {
	Pagination
	BriefRepresentation bool
}

func (o ListGroupMembersOptions) query() url.Values {
	q := url.Values{}
	o.Pagination.apply(q)
	if o.BriefRepresentation {
		q.Set(queryBriefRepresentation, "true")
	}
	return q
}

// CreateGroupOptions describes a new group.
type CreateGroupOptions struct {
	Name       string              `json:"name"`
	Attributes map[string][]string `json:"attributes,omitempty"`
}

func (o CreateGroupOptions) validate() error {
	return required("name", o.Name)
}

// UpdateGroupOptions carries the writable fields of a group. Empty Name
// keeps the existing name.
type UpdateGroupOptions struct {
	Name       string              `json:"name,omitempty"`
	Attributes map[string][]string `json:"attributes,omitempty"`
}

// GroupsService groups operations against /admin/realms/{realm}/groups.
type GroupsService struct{ client *Client }

// Get fetches a group by id.
func (s *GroupsService) Get(ctx context.Context, groupID string) (*Group, error) {
	if err := s.client.requireAuth(); err != nil {
		return nil, err
	}
	if err := required("groupID", groupID); err != nil {
		return nil, err
	}
	res, err := s.client.do(ctx, requestSpec{
		method:     http.MethodGet,
		endpoint:       pathGroup,
		pathParams: map[string]string{paramRealm: s.client.realm, paramGroup: groupID},
	})
	if err != nil {
		return nil, err
	}
	var group Group
	if err := json.Unmarshal(res.body, &group); err != nil {
		return nil, fmt.Errorf("decode response: %w", err)
	}
	return &group, nil
}

// List returns groups matching opts.
func (s *GroupsService) List(ctx context.Context, opts ListGroupsOptions) ([]*Group, error) {
	if err := s.client.requireAuth(); err != nil {
		return nil, err
	}
	res, err := s.client.do(ctx, requestSpec{
		method:     http.MethodGet,
		endpoint:       pathGroups,
		pathParams: map[string]string{paramRealm: s.client.realm},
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

// Create creates a group. Keycloak responds with 201 and a Location
// header pointing at the new group; the ID is extracted from there and
// the freshly created group is fetched and returned.
func (s *GroupsService) Create(ctx context.Context, opts CreateGroupOptions) (*Group, error) {
	if err := s.client.requireAuth(); err != nil {
		return nil, err
	}
	if err := opts.validate(); err != nil {
		return nil, err
	}
	reqBody, err := json.Marshal(opts)
	if err != nil {
		return nil, fmt.Errorf("marshal create group: %w", err)
	}
	res, err := s.client.do(ctx, requestSpec{
		method:      http.MethodPost,
		endpoint:        pathGroups,
		pathParams:  map[string]string{paramRealm: s.client.realm},
		body:        reqBody,
		contentType: contentTypeJSON,
	})
	if err != nil {
		return nil, err
	}
	id, err := idFromLocation(res.headers.Get("Location"))
	if err != nil {
		return nil, fmt.Errorf("locate created group: %w", err)
	}
	return s.Get(ctx, id)
}

// idFromLocation extracts the final path segment from a Location header.
// Keycloak returns absolute URLs like
// http://host/admin/realms/{realm}/groups/{id}; only the last segment is
// useful here.
func idFromLocation(loc string) (string, error) {
	if loc == "" {
		return "", errors.New("missing Location header")
	}
	id := path.Base(loc)
	if id == "" || id == "." || id == "/" {
		return "", fmt.Errorf("invalid Location header: %q", loc)
	}
	return id, nil
}

// Update replaces the writable fields of a group.
func (s *GroupsService) Update(ctx context.Context, groupID string, opts UpdateGroupOptions) (*Group, error) {
	if err := s.client.requireAuth(); err != nil {
		return nil, err
	}
	if err := required("groupID", groupID); err != nil {
		return nil, err
	}
	reqBody, err := json.Marshal(opts)
	if err != nil {
		return nil, fmt.Errorf("marshal update group: %w", err)
	}
	if _, err := s.client.do(ctx, requestSpec{
		method:      http.MethodPut,
		endpoint:        pathGroup,
		pathParams:  map[string]string{paramRealm: s.client.realm, paramGroup: groupID},
		body:        reqBody,
		contentType: contentTypeJSON,
	}); err != nil {
		return nil, err
	}
	return s.Get(ctx, groupID)
}

// Delete removes a group.
func (s *GroupsService) Delete(ctx context.Context, groupID string) error {
	if err := s.client.requireAuth(); err != nil {
		return err
	}
	if err := required("groupID", groupID); err != nil {
		return err
	}
	_, err := s.client.do(ctx, requestSpec{
		method:     http.MethodDelete,
		endpoint:       pathGroup,
		pathParams: map[string]string{paramRealm: s.client.realm, paramGroup: groupID},
	})
	return err
}

// ListMembers returns the users in a group.
func (s *GroupsService) ListMembers(ctx context.Context, groupID string, opts ListGroupMembersOptions) ([]*User, error) {
	if err := s.client.requireAuth(); err != nil {
		return nil, err
	}
	if err := required("groupID", groupID); err != nil {
		return nil, err
	}
	res, err := s.client.do(ctx, requestSpec{
		method:     http.MethodGet,
		endpoint:       pathGroupMembers,
		pathParams: map[string]string{paramRealm: s.client.realm, paramGroup: groupID},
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

// ListClientRoles returns the client roles mapped to a group.
func (s *GroupsService) ListClientRoles(ctx context.Context, clientUUID, groupID string) ([]*Role, error) {
	if err := s.client.requireAuth(); err != nil {
		return nil, err
	}
	if err := errors.Join(
		required("clientUUID", clientUUID),
		required("groupID", groupID),
	); err != nil {
		return nil, err
	}
	res, err := s.client.do(ctx, requestSpec{
		method:     http.MethodGet,
		endpoint:       pathGroupClientRoleMappings,
		pathParams: map[string]string{paramRealm: s.client.realm, paramClientUUID: clientUUID, paramGroup: groupID},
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

// AddClientRoles assigns client roles (by id) to a group.
func (s *GroupsService) AddClientRoles(ctx context.Context, clientUUID, groupID string, roleIDs []string) ([]*Role, error) {
	return s.modifyClientRoles(ctx, http.MethodPost, clientUUID, groupID, roleIDs)
}

// RemoveClientRoles unassigns client roles (by id) from a group.
func (s *GroupsService) RemoveClientRoles(ctx context.Context, clientUUID, groupID string, roleIDs []string) ([]*Role, error) {
	return s.modifyClientRoles(ctx, http.MethodDelete, clientUUID, groupID, roleIDs)
}

func (s *GroupsService) modifyClientRoles(ctx context.Context, method, clientUUID, groupID string, roleIDs []string) ([]*Role, error) {
	if err := s.client.requireAuth(); err != nil {
		return nil, err
	}
	if err := errors.Join(
		required("clientUUID", clientUUID),
		required("groupID", groupID),
	); err != nil {
		return nil, err
	}
	if len(roleIDs) == 0 {
		return nil, errors.New("roleIDs is required")
	}

	var roles []*Role
	var err error
	if method == http.MethodPost {
		roles, err = s.client.Roles.ListClientRoles(ctx, clientUUID, ListClientRolesOptions{})
	} else {
		roles, err = s.ListClientRoles(ctx, clientUUID, groupID)
	}
	if err != nil {
		return nil, err
	}
	reqBody, err := resolveRolesForBody(roles, roleIDs)
	if err != nil {
		return nil, err
	}
	if _, err := s.client.do(ctx, requestSpec{
		method:      method,
		endpoint:        pathGroupClientRoleMappings,
		pathParams:  map[string]string{paramRealm: s.client.realm, paramClientUUID: clientUUID, paramGroup: groupID},
		body:        reqBody,
		contentType: contentTypeJSON,
	}); err != nil {
		return nil, err
	}
	return s.ListClientRoles(ctx, clientUUID, groupID)
}

