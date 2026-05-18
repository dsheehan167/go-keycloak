package keycloak

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strconv"
)

// Policy models an authorization policy attached to a client.
type Policy struct {
	ID               string           `json:"id,omitempty"`
	Name             string           `json:"name,omitempty"`
	Description      string           `json:"description,omitempty"`
	Type             PolicyType       `json:"type,omitempty"`
	Logic            PolicyLogic      `json:"logic,omitempty"`
	DecisionStrategy DecisionStrategy `json:"decisionStrategy,omitempty"`
	Config           *PolicyConfig    `json:"config,omitempty"`
}

// PolicyConfig is the deserialised "config" subobject of a policy. Keycloak
// returns the inner "roles" value as a JSON-encoded string; the custom
// UnmarshalJSON below transparently decodes it into a typed slice.
type PolicyConfig struct {
	Roles []*PolicyRole `json:"roles,omitempty"`
}

// PolicyRole identifies a role referenced by a role policy. Required marks
// whether the policy demands the role (true) or merely permits it (false).
type PolicyRole struct {
	ID       string `json:"id,omitempty"`
	Required bool   `json:"required"`
}

// UnmarshalJSON decodes the Keycloak shape where Config.Roles is a string
// containing a JSON array, e.g. {"roles": "[{\"id\":\"...\"}]"}.
func (pc *PolicyConfig) UnmarshalJSON(data []byte) error {
	var raw struct {
		Roles string `json:"roles"`
	}
	if err := json.Unmarshal(data, &raw); err != nil {
		return fmt.Errorf("decode policy config: %w", err)
	}
	if raw.Roles == "" {
		return nil
	}
	if err := json.Unmarshal([]byte(raw.Roles), &pc.Roles); err != nil {
		return fmt.Errorf("decode policy roles: %w", err)
	}
	return nil
}

// ListPoliciesOptions filters PoliciesService.List.
type ListPoliciesOptions struct {
	Pagination
	Name              string
	Type              PolicyType
	Logic             PolicyLogic
	DecisionStrategy  DecisionStrategy
	ReturnPermissions bool
}

func (o ListPoliciesOptions) query() url.Values {
	q := url.Values{}
	o.Pagination.apply(q)
	if o.Name != "" {
		q.Set(queryName, o.Name)
	}
	if o.Type != "" {
		q.Set(queryType, string(o.Type))
	}
	if o.Logic != "" {
		q.Set(queryLogic, string(o.Logic))
	}
	if o.DecisionStrategy != "" {
		q.Set(queryDecisionStrategy, string(o.DecisionStrategy))
	}
	// Keycloak's default is to include permission listings. The legacy
	// client always sent permission=false unless the caller opted in.
	q.Set(queryPermission, strconv.FormatBool(o.ReturnPermissions))
	return q
}

// UpdatePolicyOptions carries the writable fields of a policy. Nil fields
// keep their existing value.
type UpdatePolicyOptions struct {
	Name             *string
	Description      *string
	Type             *PolicyType
	Logic            *PolicyLogic
	DecisionStrategy *DecisionStrategy
}

// PoliciesService groups operations on authorization policies attached to
// a client.
type PoliciesService struct{ client *Client }

// Get fetches a policy by id under a client.
func (s *PoliciesService) Get(ctx context.Context, clientUUID, policyID string) (*Policy, error) {
	if err := s.client.requireAuth(); err != nil {
		return nil, err
	}
	if err := errors.Join(
		required("clientUUID", clientUUID),
		required("policyID", policyID),
	); err != nil {
		return nil, err
	}
	res, err := s.client.do(ctx, requestSpec{
		method:     http.MethodGet,
		endpoint:       pathClientPolicy,
		pathParams: map[string]string{paramRealm: s.client.realm, paramClientUUID: clientUUID, paramPolicy: policyID},
	})
	if err != nil {
		return nil, err
	}
	var policy Policy
	if err := json.Unmarshal(res.body, &policy); err != nil {
		return nil, fmt.Errorf("decode response: %w", err)
	}
	return &policy, nil
}

// List returns the policies under a client.
func (s *PoliciesService) List(ctx context.Context, clientUUID string, opts ListPoliciesOptions) ([]*Policy, error) {
	if err := s.client.requireAuth(); err != nil {
		return nil, err
	}
	if err := required("clientUUID", clientUUID); err != nil {
		return nil, err
	}
	res, err := s.client.do(ctx, requestSpec{
		method:     http.MethodGet,
		endpoint:       pathClientPolicies,
		pathParams: map[string]string{paramRealm: s.client.realm, paramClientUUID: clientUUID},
		query:      opts.query(),
	})
	if err != nil {
		return nil, err
	}
	var policies []*Policy
	if err := json.Unmarshal(res.body, &policies); err != nil {
		return nil, fmt.Errorf("decode response: %w", err)
	}
	return policies, nil
}

// Update edits a policy's writable fields. Role membership is left
// untouched; use AddRoles / RemoveRoles for that.
func (s *PoliciesService) Update(ctx context.Context, clientUUID, policyID string, opts UpdatePolicyOptions) (*Policy, error) {
	if err := s.client.requireAuth(); err != nil {
		return nil, err
	}
	if err := errors.Join(
		required("clientUUID", clientUUID),
		required("policyID", policyID),
	); err != nil {
		return nil, err
	}
	existing, err := s.Get(ctx, clientUUID, policyID)
	if err != nil {
		return nil, fmt.Errorf("read policy before update: %w", err)
	}
	update := buildPolicyUpdate(existing, opts, existing.Config.roles())
	if err := update.validate(); err != nil {
		return nil, err
	}
	reqBody, err := json.Marshal(update)
	if err != nil {
		return nil, fmt.Errorf("marshal policy update: %w", err)
	}
	if _, err := s.client.do(ctx, requestSpec{
		method:      http.MethodPut,
		endpoint:        pathClientPolicyRole,
		pathParams:  map[string]string{paramRealm: s.client.realm, paramClientUUID: clientUUID, paramPolicy: policyID},
		body:        reqBody,
		contentType: contentTypeJSON,
	}); err != nil {
		return nil, err
	}
	return s.Get(ctx, clientUUID, policyID)
}

// AddRoles adds roles to a role-type policy, returning the refreshed
// policy. Roles already present on the policy are skipped.
func (s *PoliciesService) AddRoles(ctx context.Context, clientUUID, policyID string, roles []*PolicyRole) (*Policy, error) {
	if err := s.client.requireAuth(); err != nil {
		return nil, err
	}
	if err := errors.Join(
		required("clientUUID", clientUUID),
		required("policyID", policyID),
	); err != nil {
		return nil, err
	}
	if len(roles) == 0 {
		return nil, errors.New("roles is required")
	}
	existing, err := s.Get(ctx, clientUUID, policyID)
	if err != nil {
		return nil, fmt.Errorf("read policy before add: %w", err)
	}
	have := existing.Config.roles()
	seen := make(map[string]bool, len(have))
	for _, r := range have {
		seen[r.ID] = true
	}
	for _, nr := range roles {
		if seen[nr.ID] {
			continue
		}
		have = append(have, nr)
		seen[nr.ID] = true
	}
	return s.putRoles(ctx, clientUUID, policyID, existing, have)
}

// RemoveRoles drops the given role ids from a role-type policy.
func (s *PoliciesService) RemoveRoles(ctx context.Context, clientUUID, policyID string, roleIDs []string) (*Policy, error) {
	if err := s.client.requireAuth(); err != nil {
		return nil, err
	}
	if err := errors.Join(
		required("clientUUID", clientUUID),
		required("policyID", policyID),
	); err != nil {
		return nil, err
	}
	if len(roleIDs) == 0 {
		return nil, errors.New("roleIDs is required")
	}
	existing, err := s.Get(ctx, clientUUID, policyID)
	if err != nil {
		return nil, fmt.Errorf("read policy before remove: %w", err)
	}
	drop := make(map[string]bool, len(roleIDs))
	for _, id := range roleIDs {
		drop[id] = true
	}
	kept := make([]*PolicyRole, 0, len(existing.Config.roles()))
	for _, r := range existing.Config.roles() {
		if drop[r.ID] {
			continue
		}
		kept = append(kept, r)
	}
	return s.putRoles(ctx, clientUUID, policyID, existing, kept)
}

func (s *PoliciesService) putRoles(ctx context.Context, clientUUID, policyID string, existing *Policy, roles []*PolicyRole) (*Policy, error) {
	update := buildPolicyUpdate(existing, UpdatePolicyOptions{}, roles)
	if err := update.validate(); err != nil {
		return nil, err
	}
	reqBody, err := json.Marshal(update)
	if err != nil {
		return nil, fmt.Errorf("marshal policy roles: %w", err)
	}
	if _, err := s.client.do(ctx, requestSpec{
		method:      http.MethodPut,
		endpoint:        pathClientPolicyRole,
		pathParams:  map[string]string{paramRealm: s.client.realm, paramClientUUID: clientUUID, paramPolicy: policyID},
		body:        reqBody,
		contentType: contentTypeJSON,
	}); err != nil {
		return nil, err
	}
	return s.Get(ctx, clientUUID, policyID)
}

// policyUpdate is the flat JSON shape Keycloak accepts for role policy
// updates.
type policyUpdate struct {
	Name             string           `json:"name"`
	Description      string           `json:"description"`
	Type             PolicyType       `json:"type"`
	Logic            PolicyLogic      `json:"logic"`
	DecisionStrategy DecisionStrategy `json:"decisionStrategy"`
	Roles            []*PolicyRole    `json:"roles"`
}

func buildPolicyUpdate(p *Policy, opts UpdatePolicyOptions, roles []*PolicyRole) *policyUpdate {
	return &policyUpdate{
		Name:             coalesce(opts.Name, p.Name),
		Description:      coalesce(opts.Description, p.Description),
		Type:             coalesce(opts.Type, p.Type),
		Logic:            coalesce(opts.Logic, p.Logic),
		DecisionStrategy: coalesce(opts.DecisionStrategy, p.DecisionStrategy),
		Roles:            roles,
	}
}

func (u *policyUpdate) validate() error {
	if u == nil {
		return errors.New("policy update is nil")
	}
	if u.Name == "" {
		return errors.New("policy name is required")
	}
	if !slices.Contains(PolicyTypes(), u.Type) {
		return fmt.Errorf("invalid policy type %q", u.Type)
	}
	if !slices.Contains(PolicyLogics(), u.Logic) {
		return fmt.Errorf("invalid policy logic %q", u.Logic)
	}
	if !slices.Contains(DecisionStrategies(), u.DecisionStrategy) {
		return fmt.Errorf("invalid decision strategy %q", u.DecisionStrategy)
	}
	return nil
}

func (pc *PolicyConfig) roles() []*PolicyRole {
	if pc == nil {
		return nil
	}
	return pc.Roles
}
