package keycloak

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
)

// User models a Keycloak user. Attribute coverage matches the legacy
// client; add fields here as new ones are needed.
type User struct {
	ID               string `json:"id"`
	CreatedTimestamp int64  `json:"createdTimestamp"`
	Username         string `json:"username"`
	Enabled          bool   `json:"enabled"`
	TOTP             bool   `json:"totp"`
	EmailVerified    bool   `json:"emailVerified"`
	FirstName        string `json:"firstName"`
	LastName         string `json:"lastName"`
	Email            string `json:"email"`
}

// ListUsersOptions filters the result of UsersService.List.
type ListUsersOptions struct {
	Pagination
	BriefRepresentation bool
	Enabled             *bool
	Search              string
}

func (o ListUsersOptions) query() url.Values {
	q := url.Values{}
	o.Pagination.apply(q)
	if o.BriefRepresentation {
		q.Set(queryBriefRepresentation, "true")
	}
	if o.Enabled != nil {
		q.Set(queryEnabled, strconv.FormatBool(*o.Enabled))
	}
	if o.Search != "" {
		q.Set(querySearch, o.Search)
	}
	return q
}

// UsersService groups operations against /admin/realms/{realm}/users.
type UsersService struct{ client *Client }

// Get fetches a user by their UUID.
func (s *UsersService) Get(ctx context.Context, userID string) (*User, error) {
	if err := s.client.requireAuth(); err != nil {
		return nil, err
	}
	if err := required("userID", userID); err != nil {
		return nil, err
	}
	res, err := s.client.do(ctx, requestSpec{
		method:     http.MethodGet,
		endpoint:       pathUser,
		pathParams: map[string]string{paramRealm: s.client.realm, paramUser: userID},
	})
	if err != nil {
		return nil, err
	}
	var user User
	if err := json.Unmarshal(res.body, &user); err != nil {
		return nil, fmt.Errorf("decode response: %w", err)
	}
	return &user, nil
}

// List returns users matching opts.
func (s *UsersService) List(ctx context.Context, opts ListUsersOptions) ([]*User, error) {
	if err := s.client.requireAuth(); err != nil {
		return nil, err
	}
	res, err := s.client.do(ctx, requestSpec{
		method:     http.MethodGet,
		endpoint:       pathUsers,
		pathParams: map[string]string{paramRealm: s.client.realm},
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

// ListClientRoles returns the client roles mapped to a user.
func (s *UsersService) ListClientRoles(ctx context.Context, clientUUID, userID string) ([]*Role, error) {
	if err := s.client.requireAuth(); err != nil {
		return nil, err
	}
	if err := errors.Join(
		required("clientUUID", clientUUID),
		required("userID", userID),
	); err != nil {
		return nil, err
	}
	res, err := s.client.do(ctx, requestSpec{
		method:     http.MethodGet,
		endpoint:       pathUserClientRoleMappings,
		pathParams: map[string]string{paramRealm: s.client.realm, paramClientUUID: clientUUID, paramUser: userID},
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

// AddClientRoles assigns client roles (by id) to a user, returning the
// user's full set of role mappings afterwards.
func (s *UsersService) AddClientRoles(ctx context.Context, clientUUID, userID string, roleIDs []string) ([]*Role, error) {
	return s.modifyClientRoles(ctx, http.MethodPost, clientUUID, userID, roleIDs)
}

// RemoveClientRoles unassigns client roles (by id) from a user.
func (s *UsersService) RemoveClientRoles(ctx context.Context, clientUUID, userID string, roleIDs []string) ([]*Role, error) {
	return s.modifyClientRoles(ctx, http.MethodDelete, clientUUID, userID, roleIDs)
}

func (s *UsersService) modifyClientRoles(ctx context.Context, method, clientUUID, userID string, roleIDs []string) ([]*Role, error) {
	if err := s.client.requireAuth(); err != nil {
		return nil, err
	}
	if err := errors.Join(
		required("clientUUID", clientUUID),
		required("userID", userID),
	); err != nil {
		return nil, err
	}
	if len(roleIDs) == 0 {
		return nil, errors.New("roleIDs is required")
	}

	// For POST we look the names up from the client's full role list;
	// for DELETE we look them up from the user's current mappings. Either
	// way Keycloak insists on receiving {id, name} pairs.
	var roles []*Role
	var err error
	if method == http.MethodPost {
		roles, err = s.client.Roles.ListClientRoles(ctx, clientUUID, ListClientRolesOptions{})
	} else {
		roles, err = s.ListClientRoles(ctx, clientUUID, userID)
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
		endpoint:        pathUserClientRoleMappings,
		pathParams:  map[string]string{paramRealm: s.client.realm, paramClientUUID: clientUUID, paramUser: userID},
		body:        reqBody,
		contentType: contentTypeJSON,
	}); err != nil {
		return nil, err
	}
	return s.ListClientRoles(ctx, clientUUID, userID)
}

// ListGroups returns the groups a user is a member of.
func (s *UsersService) ListGroups(ctx context.Context, userID string) ([]*Group, error) {
	if err := s.client.requireAuth(); err != nil {
		return nil, err
	}
	if err := required("userID", userID); err != nil {
		return nil, err
	}
	res, err := s.client.do(ctx, requestSpec{
		method:     http.MethodGet,
		endpoint:       pathUserGroupMemberships,
		pathParams: map[string]string{paramRealm: s.client.realm, paramUser: userID},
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

// AddToGroup adds the user to a group.
func (s *UsersService) AddToGroup(ctx context.Context, userID, groupID string) error {
	return s.modifyGroup(ctx, http.MethodPut, userID, groupID)
}

// RemoveFromGroup removes the user from a group.
func (s *UsersService) RemoveFromGroup(ctx context.Context, userID, groupID string) error {
	return s.modifyGroup(ctx, http.MethodDelete, userID, groupID)
}

func (s *UsersService) modifyGroup(ctx context.Context, method, userID, groupID string) error {
	if err := s.client.requireAuth(); err != nil {
		return err
	}
	if err := errors.Join(
		required("userID", userID),
		required("groupID", groupID),
	); err != nil {
		return err
	}
	_, err := s.client.do(ctx, requestSpec{
		method:     method,
		endpoint:       pathUserGroupMembership,
		pathParams: map[string]string{paramRealm: s.client.realm, paramUser: userID, paramGroup: groupID},
	})
	return err
}
