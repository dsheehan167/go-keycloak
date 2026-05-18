package keycloak

// GrantType is an OAuth2 / OIDC grant type understood by Keycloak's token
// endpoint.
type GrantType string

const (
	GrantPassword          GrantType = "password"
	GrantRefreshToken      GrantType = "refresh_token"
	GrantClientCredentials GrantType = "client_credentials"
	GrantImplicit          GrantType = "implicit"
	GrantAuthorizationCode GrantType = "authorization_code"
	GrantUMA               GrantType = "urn:ietf:params:oauth:grant-type:uma-ticket"
	GrantTokenExchange     GrantType = "urn:ietf:params:oauth:grant-type:token-exchange"
)

func (g GrantType) String() string { return string(g) }

// TokenType identifies a token in an exchange / introspection request.
type TokenType string

const (
	TokenAccess  TokenType = "urn:ietf:params:oauth:token-type:access_token"
	TokenRefresh TokenType = "urn:ietf:params:oauth:token-type:refresh_token"
)

func (t TokenType) String() string { return string(t) }

// PolicyType identifies the kind of authorization policy.
type PolicyType string

const (
	PolicyTypeScope PolicyType = "scope"
	PolicyTypeRole  PolicyType = "role"
)

// PolicyLogic controls whether the policy grants or denies access when its
// conditions match.
type PolicyLogic string

const (
	PolicyLogicPositive PolicyLogic = "POSITIVE"
	PolicyLogicNegative PolicyLogic = "NEGATIVE"
)

// DecisionStrategy decides how Keycloak combines the results of multiple
// rules within a single policy.
type DecisionStrategy string

const (
	DecisionUnanimous   DecisionStrategy = "UNANIMOUS"
	DecisionAffirmative DecisionStrategy = "AFFIRMATIVE"
	DecisionConsensus   DecisionStrategy = "CONSENSUS"
)

// PolicyTypes returns the set of supported policy types.
func PolicyTypes() []PolicyType {
	return []PolicyType{PolicyTypeRole, PolicyTypeScope}
}

// PolicyLogics returns the set of supported policy logics.
func PolicyLogics() []PolicyLogic {
	return []PolicyLogic{PolicyLogicPositive, PolicyLogicNegative}
}

// DecisionStrategies returns the set of supported decision strategies.
func DecisionStrategies() []DecisionStrategy {
	return []DecisionStrategy{DecisionUnanimous, DecisionAffirmative, DecisionConsensus}
}

// responseModePermissions is the value sent on the token endpoint to request
// a list of permissions instead of a token (UMA flow).
const responseModePermissions = "permissions"

const (
	contentTypeJSON = "application/json"
	contentTypeForm = "application/x-www-form-urlencoded"
)
