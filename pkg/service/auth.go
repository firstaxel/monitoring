package service

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/mail"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	null "github.com/aarondl/null/v9"
	"github.com/jackc/pgx/v5/pgtype"
	"golang.org/x/crypto/argon2"

	"github.com/firstaxel/monitoring/pkg/apperr"
	"github.com/firstaxel/monitoring/pkg/db"
	authsqlc "github.com/firstaxel/monitoring/pkg/db/auth/sqlc"
	emailpkg "github.com/firstaxel/monitoring/pkg/email"
	"github.com/firstaxel/monitoring/pkg/events"
	"github.com/firstaxel/monitoring/pkg/secretbox"
)

// Organization RBAC role constants stored in auth_db.memberships and invitations.
const (
	RoleOwner     = "OWNER"
	RoleAdmin     = "ADMIN"
	RoleDeveloper = "DEVELOPER"
	RoleAuditor   = "AUDITOR"
)

// Authentication method constants populated on AuthPrincipal.AuthMethod.
const (
	AuthMethodJWT    = "jwt"
	AuthMethodAPIKey = "api_key"
)

// Supported OAuth provider names.
const (
	OAuthProviderGitHub = "github"
	OAuthProviderGoogle = "google"
)

// API key prefix constants.
const (
	APIKeyPrefixAny  = "au_"
	APIKeyPrefixLive = "au_live_"
)

// Common API key scope constants.
const (
	ScopeProxyWrite   = "proxy:write"
	ScopeRunsRead     = "runs:read"
	ScopeRunsRollback = "runs:rollback"
	ScopePolicyWrite  = "policy:write"
)

// Device authorization status constants stored in auth_db.device_auth_codes.
const (
	DeviceAuthStatusPending  = "PENDING"
	DeviceAuthStatusApproved = "APPROVED"
	DeviceAuthStatusConsumed = "CONSUMED"
	DeviceAuthStatusDenied   = "DENIED"
	DeviceAuthStatusExpired  = "EXPIRED"
)

const (
	defaultAccessTokenTTL       = 15 * time.Minute
	defaultRefreshTokenTTL      = 30 * 24 * time.Hour
	defaultInvitationTTL        = 7 * 24 * time.Hour
	defaultEmailVerificationTTL = 24 * time.Hour
	defaultDeviceAuthTTL        = 10 * time.Minute
	defaultDeviceAuthInterval   = 5 * time.Second
	defaultDeviceAuthClientName = "agent-undo-cli"
	defaultAppPublicURL         = "http://localhost:3000"
	maxDeviceAuthClientNameLen  = 128
	maxDeviceCodeInsertAttempts = 5
	deviceUserCodeLen           = 8
	// Crockford base32 without 0/O/1/I/L/U to avoid visual ambiguity.
	deviceUserCodeAlphabet  = "23456789ABCDEFGHJKMNPQRSTVWXYZ"
	defaultOAuthHTTPTimeout = 10 * time.Second
	maxOAuthResponseBytes   = 1 << 20

	minJWTSigningKeyBytes = 32
	minPasswordBytes      = 8
	maxPasswordBytes      = 1024
	apiKeyRandomChars     = 43 // 62^43 >= 2^256 (32 bytes of entropy).
	apiKeyPrefixRandChars = 8
	jwtClockSkewSeconds   = 60
	randomTokenBytes      = 32

	argonMemoryKiB   uint32 = 64 * 1024
	argonIterations  uint32 = 3
	argonParallelism uint8  = 2
	argonSaltLen            = 16
	argonKeyLen      uint32 = 32
	maxArgonMemory   uint32 = 256 * 1024
	maxArgonIters    uint32 = 10

	bootstrapAdvisoryLockKey int64 = 0x61757468_626f6f74 // "authboot"
	orgMemberLockMaxRetries        = 20
	orgMemberLockRetryDelay        = 25 * time.Millisecond

	base62Alphabet = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"

	defaultGitHubTokenURL  = "https://github.com/login/oauth/access_token"
	defaultGitHubUserURL   = "https://api.github.com/user"
	defaultGitHubEmailsURL = "https://api.github.com/user/emails"
	defaultGoogleTokenURL  = "https://oauth2.googleapis.com/token"
	defaultGoogleUserURL   = "https://openidconnect.googleapis.com/v1/userinfo"
)

var (
	slugRegexp        = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)
	nonSlugCharsRegex = regexp.MustCompile(`[^a-z0-9]+`)
)

// AuthRepository defines the auth_db data access methods required by
// AuthService. *authdb.DB satisfies this interface.
type AuthRepository interface {
	authsqlc.Querier
	InTx(ctx context.Context, fn func(authsqlc.Querier) error) error
	TryAdvisoryLock(ctx context.Context, key int64) (unlock func() error, locked bool, err error)
}

// MemberQuotaEnforcer optionally checks whether an organization may add
// another member before an invitation is created or accepted.
type MemberQuotaEnforcer interface {
	CheckAddMember(ctx context.Context, orgID string) error
}

// OAuthIdentity describes a verified identity returned by an OAuth or
// federated identity provider during authorization-code exchange.
type OAuthIdentity struct {
	ProviderUserID string
	Email          string
	EmailVerified  bool
	Name           string
	Metadata       map[string]any
}

// OAuthProvider exchanges an authorization code for a provider identity.
// Built-in implementations exist for GitHub and Google; additional OIDC or
// enterprise IdP providers can be registered via WithOAuthProvider.
type OAuthProvider interface {
	Name() string
	Exchange(ctx context.Context, code, redirectURI string) (OAuthIdentity, error)
}

// PasswordHasher hashes and verifies plaintext passwords using an encoded
// self-describing format (PHC string format for the default Argon2idHasher).
type PasswordHasher interface {
	Hash(password string) (string, error)
	Verify(password, encoded string) (bool, error)
}

// TokenAuthenticator validates bearer tokens not handled by the built-in
// au_... API key or internal HS256 JWT authenticators. Returning (nil, nil)
// indicates the authenticator does not claim the token and allows AuthService
// to continue to the next authenticator.
type TokenAuthenticator interface {
	Authenticate(ctx context.Context, token, requestedOrgID string) (*AuthPrincipal, error)
}

// OAuthEndpoints overrides the upstream OAuth provider URLs used by the
// built-in GitHub and Google OAuth providers.
type OAuthEndpoints struct {
	GitHubTokenURL  string
	GitHubUserURL   string
	GitHubEmailsURL string
	GoogleTokenURL  string
	GoogleUserURL   string
}

// AuthConfig configures AuthService token signing, signup gating, TTLs, and
// OAuth provider credentials.
type AuthConfig struct {
	JWTSigningKey               string
	EncryptionKey               []byte
	AppPublicURL                string
	AllowSignup                 bool
	RequireVerifiedEmailForKeys bool
	AccessTokenTTL              time.Duration
	RefreshTokenTTL             time.Duration
	InvitationTTL               time.Duration
	EmailVerificationTTL        time.Duration
	GitHubClientID              string
	GitHubClientSecret          string
	GoogleClientID              string
	GoogleClientSecret          string
}

// AuthOption configures optional dependencies on AuthService.
type AuthOption func(*AuthService)

// WithMemberQuotaEnforcer installs an optional MemberQuotaEnforcer called
// before inviting or accepting a new organization member.
func WithMemberQuotaEnforcer(enforcer MemberQuotaEnforcer) AuthOption {
	return func(s *AuthService) {
		s.quotaMu.Lock()
		s.memberQuota = enforcer
		s.quotaMu.Unlock()
	}
}

// WithAuthEventBus installs an optional event bus used to publish
// AuthInvalidatedEvent messages on logout, API key revocation, and membership
// changes. Publish errors are logged and never fail auth mutations.
func WithAuthEventBus(bus events.Bus) AuthOption {
	return func(s *AuthService) {
		s.busMu.Lock()
		s.bus = bus
		s.busMu.Unlock()
	}
}

// WithOAuthHTTPClient overrides the HTTP client used for OAuth code exchange.
func WithOAuthHTTPClient(client *http.Client) AuthOption {
	return func(s *AuthService) {
		if client != nil {
			s.httpClient = client
		}
	}
}

// WithOAuthEndpoints overrides the OAuth provider URLs used by OAuthCallback.
func WithOAuthEndpoints(endpoints OAuthEndpoints) AuthOption {
	return func(s *AuthService) {
		if endpoints.GitHubTokenURL != "" {
			s.oauthEndpoints.GitHubTokenURL = endpoints.GitHubTokenURL
		}
		if endpoints.GitHubUserURL != "" {
			s.oauthEndpoints.GitHubUserURL = endpoints.GitHubUserURL
		}
		if endpoints.GitHubEmailsURL != "" {
			s.oauthEndpoints.GitHubEmailsURL = endpoints.GitHubEmailsURL
		}
		if endpoints.GoogleTokenURL != "" {
			s.oauthEndpoints.GoogleTokenURL = endpoints.GoogleTokenURL
		}
		if endpoints.GoogleUserURL != "" {
			s.oauthEndpoints.GoogleUserURL = endpoints.GoogleUserURL
		}
	}
}

// WithOAuthProvider registers or overrides an OAuthProvider implementation
// keyed by its lowercased Name().
func WithOAuthProvider(provider OAuthProvider) AuthOption {
	return func(s *AuthService) {
		if provider == nil {
			return
		}
		name := strings.ToLower(strings.TrimSpace(provider.Name()))
		if name == "" {
			return
		}
		s.oauthProviders[name] = provider
	}
}

// WithPasswordHasher overrides the default Argon2idHasher used for password
// hashing and verification.
func WithPasswordHasher(hasher PasswordHasher) AuthOption {
	return func(s *AuthService) {
		if hasher != nil {
			s.passwordHasher = hasher
		}
	}
}

// WithTokenAuthenticator appends a custom TokenAuthenticator fallback for
// bearer tokens not handled by the built-in API key or internal JWT checks.
func WithTokenAuthenticator(authenticator TokenAuthenticator) AuthOption {
	return func(s *AuthService) {
		if authenticator != nil {
			s.tokenAuthenticators = append(s.tokenAuthenticators, authenticator)
		}
	}
}

// WithRoleValidator overrides role normalization and validation for
// InviteMember and UpdateMemberRole. When unset, only the four built-in roles
// (OWNER, ADMIN, DEVELOPER, AUDITOR) are accepted.
func WithRoleValidator(validator func(string) (string, error)) AuthOption {
	return func(s *AuthService) {
		if validator != nil {
			s.roleValidator = validator
		}
	}
}

// WithAPIKeyScopeAuthorizer overrides the default role-to-scope check applied
// in CreateAPIKey as defense-in-depth alongside the Connect-Go RBAC
// interceptor.
func WithAPIKeyScopeAuthorizer(authorizer func(role string, scopes []string) error) AuthOption {
	return func(s *AuthService) {
		if authorizer != nil {
			s.apiKeyScopeAuthorizer = authorizer
		}
	}
}

// AuthPrincipal identifies the authenticated caller resolved from a bearer
// JWT, API key, or custom TokenAuthenticator.
type AuthPrincipal struct {
	UserID     string
	OrgID      string
	SessionID  string
	Role       string
	Scopes     []string
	AuthMethod string
	Metadata   map[string]any
}

// User represents a user account in auth_db without credential secrets.
type User struct {
	ID              string
	Email           string
	Name            string
	EmailVerifiedAt *time.Time
	CreatedAt       time.Time
}

// Organization represents an auth_db workspace mapped 1:1 to tenant_id.
type Organization struct {
	ID        string
	Name      string
	Slug      string
	CreatedAt time.Time
}

// Membership represents a user's RBAC role in an organization.
type Membership struct {
	OrgID     string
	UserID    string
	Role      string
	CreatedAt time.Time
	Email     string
	Name      string
}

// OrganizationMembership pairs an organization with a user's role in it.
type OrganizationMembership struct {
	Organization Organization
	Role         string
	JoinedAt     time.Time
}

// Invitation represents non-secret invitation metadata.
type Invitation struct {
	ID         string
	OrgID      string
	Email      string
	Role       string
	ExpiresAt  time.Time
	AcceptedAt *time.Time
	CreatedAt  time.Time
}

// APIKey represents non-secret metadata for a scoped API key.
type APIKey struct {
	ID         string
	OrgID      string
	CreatedBy  string
	Name       string
	KeyPrefix  string
	Scopes     []string
	LastUsedAt *time.Time
	ExpiresAt  *time.Time
	RevokedAt  *time.Time
	CreatedAt  time.Time
}

// AuthTokens contains an access JWT and rotating refresh token pair.
type AuthTokens struct {
	AccessToken      string
	RefreshToken     string
	AccessExpiresAt  time.Time
	RefreshExpiresAt time.Time
}

// RegisterRequest contains the inputs for user registration.
type RegisterRequest struct {
	Email     string
	Password  string
	Name      string
	OrgName   string
	UserAgent string
	IPAddress string
}

// RegisterResult contains the registered user, initial organization, issued
// tokens, and verification token (for outbound email delivery only).
type RegisterResult struct {
	User                   User
	Organization           Organization
	Tokens                 AuthTokens
	EmailVerificationToken string
}

// LoginRequest contains the inputs for email/password authentication.
type LoginRequest struct {
	Email     string
	Password  string
	UserAgent string
	IPAddress string
}

// LoginResult contains the authenticated user, tokens, and org memberships.
type LoginResult struct {
	User          User
	Tokens        AuthTokens
	Organizations []OrganizationMembership
}

// RefreshTokenRequest contains the inputs for rotating a session refresh token.
type RefreshTokenRequest struct {
	RefreshToken string
}

// LogoutRequest identifies the session or refresh token to revoke.
type LogoutRequest struct {
	SessionID    string
	RefreshToken string
	UserID       string
}

// OAuthCallbackRequest contains the authorization code callback fields from
// the frontend.
type OAuthCallbackRequest struct {
	Provider    string
	Code        string
	State       string
	RedirectURI string
	UserAgent   string
	IPAddress   string
}

// OAuthCallbackResult contains the authenticated user, tokens, org
// memberships, and whether a new account was created.
type OAuthCallbackResult struct {
	User          User
	Tokens        AuthTokens
	Organizations []OrganizationMembership
	CreatedUser   bool
}

// CreateOrgRequest contains the inputs for creating an organization.
type CreateOrgRequest struct {
	UserID string
	Name   string
	Slug   string
}

// CreateOrgResult contains the newly created organization and owner membership.
type CreateOrgResult struct {
	Organization Organization
	Membership   Membership
}

// InviteMemberRequest contains the inputs for creating a member invitation.
type InviteMemberRequest struct {
	OrgID string
	Email string
	Role  string
}

// InviteMemberResult contains the created invitation metadata and the raw
// invitation token (for outbound email delivery only).
type InviteMemberResult struct {
	Invitation Invitation
	Token      string
}

// AcceptInvitationRequest contains the inputs for accepting an invitation.
type AcceptInvitationRequest struct {
	UserID string
	Token  string
}

// AcceptInvitationResult contains the joined organization and membership.
type AcceptInvitationResult struct {
	Organization Organization
	Membership   Membership
}

// UpdateMemberRoleRequest contains the inputs for changing a member's role.
type UpdateMemberRoleRequest struct {
	OrgID  string
	UserID string
	Role   string
}

// RemoveMemberRequest contains the inputs for removing a member from an org.
type RemoveMemberRequest struct {
	OrgID  string
	UserID string
}

// CreateAPIKeyRequest contains the inputs for issuing a scoped au_live_ key.
type CreateAPIKeyRequest struct {
	OrgID     string
	CreatedBy string
	Name      string
	Scopes    []string
	ExpiresAt *time.Time
}

// CreateAPIKeyResult contains the key metadata and one-time plaintext key.
type CreateAPIKeyResult struct {
	APIKey       APIKey
	PlaintextKey string
}

// RevokeAPIKeyRequest contains the inputs for revoking an API key.
type RevokeAPIKeyRequest struct {
	OrgID    string
	APIKeyID string
}

// StartDeviceAuthResult contains the secret device code for CLI polling and
// the user-facing code and verification URLs for browser approval.
type StartDeviceAuthResult struct {
	DeviceCode              string
	UserCode                string
	VerificationURI         string
	VerificationURIComplete string
	ExpiresInSeconds        int32
	IntervalSeconds         int32
}

// ApproveDeviceAuthRequest contains the inputs for approving or denying a
// pending CLI device authorization from an authenticated user session.
type ApproveDeviceAuthRequest struct {
	OrgID      string
	ApprovedBy string
	UserCode   string
	Approve    bool
	KeyName    string
	Scopes     []string
}

// ApproveDeviceAuthResult reports the status and non-secret key metadata
// resulting from approving or denying a device authorization request.
type ApproveDeviceAuthResult struct {
	Status    string
	APIKeyID  string
	KeyPrefix string
}

// PollDeviceAuthResult reports the current status of a device authorization
// request and, exactly once upon approval, the plaintext API key.
type PollDeviceAuthResult struct {
	Status    string
	APIKey    string
	OrgID     string
	KeyPrefix string
}

// BootstrapAdminResult reports the outcome of BootstrapAdmin.
type BootstrapAdminResult struct {
	User         User
	Organization Organization
	Created      bool
}

type jwtHeader struct {
	Alg string `json:"alg"`
	Typ string `json:"typ"`
}

type jwtClaims struct {
	Sub string `json:"sub"`
	Sid string `json:"sid"`
	Iat int64  `json:"iat"`
	Exp int64  `json:"exp"`
}

// AuthService implements self-contained authentication, multi-org RBAC,
// OAuth callback exchange, email verification, and scoped API keys backed
// exclusively by auth_db.
type AuthService struct {
	repo                  AuthRepository
	cfg                   AuthConfig
	jwtKey                []byte
	encryptionKey         []byte
	appPublicURL          string
	httpClient            *http.Client
	oauthEndpoints        OAuthEndpoints
	oauthProviders        map[string]OAuthProvider
	passwordHasher        PasswordHasher
	dummyPasswordHash     string
	tokenAuthenticators   []TokenAuthenticator
	roleValidator         func(string) (string, error)
	apiKeyScopeAuthorizer func(role string, scopes []string) error

	quotaMu     sync.RWMutex
	memberQuota MemberQuotaEnforcer

	busMu sync.RWMutex
	bus   events.Bus
}

// NewAuthService creates an AuthService backed by repo and configured by cfg.
func NewAuthService(repo AuthRepository, cfg AuthConfig, opts ...AuthOption) (*AuthService, error) {
	if repo == nil {
		return nil, errors.New("auth: repository must not be nil")
	}

	if len(cfg.JWTSigningKey) < minJWTSigningKeyBytes {
		return nil, fmt.Errorf("auth: jwt signing key must be at least %d bytes", minJWTSigningKeyBytes)
	}
	if len(cfg.EncryptionKey) != 0 && len(cfg.EncryptionKey) != secretbox.KeySize {
		return nil, fmt.Errorf("auth: encryption key must be %d bytes", secretbox.KeySize)
	}

	appPublicURL := strings.TrimRight(strings.TrimSpace(cfg.AppPublicURL), "/")
	if appPublicURL == "" {
		appPublicURL = defaultAppPublicURL
	}

	if cfg.AccessTokenTTL <= 0 {
		cfg.AccessTokenTTL = defaultAccessTokenTTL
	}
	if cfg.RefreshTokenTTL <= 0 {
		cfg.RefreshTokenTTL = defaultRefreshTokenTTL
	}
	if cfg.InvitationTTL <= 0 {
		cfg.InvitationTTL = defaultInvitationTTL
	}
	if cfg.EmailVerificationTTL <= 0 {
		cfg.EmailVerificationTTL = defaultEmailVerificationTTL
	}

	svc := &AuthService{
		repo:          repo,
		cfg:           cfg,
		jwtKey:        []byte(cfg.JWTSigningKey),
		encryptionKey: slices.Clone(cfg.EncryptionKey),
		appPublicURL:  appPublicURL,
		httpClient: &http.Client{
			Timeout: defaultOAuthHTTPTimeout,
		},
		oauthEndpoints: OAuthEndpoints{
			GitHubTokenURL:  defaultGitHubTokenURL,
			GitHubUserURL:   defaultGitHubUserURL,
			GitHubEmailsURL: defaultGitHubEmailsURL,
			GoogleTokenURL:  defaultGoogleTokenURL,
			GoogleUserURL:   defaultGoogleUserURL,
		},
		oauthProviders:        make(map[string]OAuthProvider),
		passwordHasher:        NewArgon2idHasher(),
		roleValidator:         normalizeAndValidateRole,
		apiKeyScopeAuthorizer: defaultAuthorizeAPIKeyScopes,
	}

	for _, opt := range opts {
		if opt != nil {
			opt(svc)
		}
	}

	// Precompute a dummy hash using the active hasher so Login can perform
	// comparable verification work on missing or OAuth-only accounts.
	dummySecret, _, err := generateTokenAndHash()
	if err != nil {
		return nil, fmt.Errorf("auth: generate dummy password secret: %w", err)
	}
	dummyHash, err := svc.passwordHasher.Hash(dummySecret)
	if err != nil {
		return nil, fmt.Errorf("auth: hash dummy password: %w", err)
	}
	svc.dummyPasswordHash = dummyHash

	// Register built-in providers after opts so WithOAuthHTTPClient and
	// WithOAuthEndpoints apply regardless of option order, while explicit
	// WithOAuthProvider registrations take precedence.
	if _, exists := svc.oauthProviders[OAuthProviderGitHub]; !exists {
		svc.oauthProviders[OAuthProviderGitHub] = &gitHubOAuthProvider{
			clientID:     svc.cfg.GitHubClientID,
			clientSecret: svc.cfg.GitHubClientSecret,
			tokenURL:     svc.oauthEndpoints.GitHubTokenURL,
			userURL:      svc.oauthEndpoints.GitHubUserURL,
			emailsURL:    svc.oauthEndpoints.GitHubEmailsURL,
			httpClient:   svc.httpClient,
		}
	}
	if _, exists := svc.oauthProviders[OAuthProviderGoogle]; !exists {
		svc.oauthProviders[OAuthProviderGoogle] = &googleOAuthProvider{
			clientID:     svc.cfg.GoogleClientID,
			clientSecret: svc.cfg.GoogleClientSecret,
			tokenURL:     svc.oauthEndpoints.GoogleTokenURL,
			userURL:      svc.oauthEndpoints.GoogleUserURL,
			httpClient:   svc.httpClient,
		}
	}

	return svc, nil
}

// SetMemberQuotaEnforcer sets or clears the optional MemberQuotaEnforcer used
// on InviteMember and AcceptInvitation.
func (s *AuthService) SetMemberQuotaEnforcer(enforcer MemberQuotaEnforcer) {
	s.quotaMu.Lock()
	s.memberQuota = enforcer
	s.quotaMu.Unlock()
}

func (s *AuthService) getMemberQuotaEnforcer() MemberQuotaEnforcer {
	s.quotaMu.RLock()
	defer s.quotaMu.RUnlock()

	return s.memberQuota
}

func (s *AuthService) checkMemberQuota(ctx context.Context, orgID string) error {
	enforcer := s.getMemberQuotaEnforcer()
	if enforcer == nil {
		return nil
	}

	return enforcer.CheckAddMember(ctx, orgID)
}

func (s *AuthService) validateRole(raw string) (string, error) {
	if s.roleValidator != nil {
		return s.roleValidator(raw)
	}

	return normalizeAndValidateRole(raw)
}

func (s *AuthService) authorizeAPIKeyScopes(role string, scopes []string) error {
	if s.apiKeyScopeAuthorizer != nil {
		return s.apiKeyScopeAuthorizer(role, scopes)
	}

	return defaultAuthorizeAPIKeyScopes(role, scopes)
}

// Register creates a user account, default organization with OWNER membership,
// email verification token, and active session when signup is enabled.
func (s *AuthService) Register(ctx context.Context, req RegisterRequest) (RegisterResult, error) {
	if !s.cfg.AllowSignup {
		return RegisterResult{}, forbiddenError("signup is disabled")
	}

	email, err := normalizeAndValidateEmail(req.Email)
	if err != nil {
		return RegisterResult{}, err
	}

	if err := validatePassword(req.Password); err != nil {
		return RegisterResult{}, err
	}

	name := strings.TrimSpace(req.Name)
	orgName := strings.TrimSpace(req.OrgName)
	if orgName == "" {
		orgName = defaultOrgName(name, email)
	}

	passwordHash, err := s.passwordHasher.Hash(req.Password)
	if err != nil {
		return RegisterResult{}, fmt.Errorf("hash password: %w", err)
	}

	userID, err := newUUID()
	if err != nil {
		return RegisterResult{}, err
	}

	orgID, err := newUUID()
	if err != nil {
		return RegisterResult{}, err
	}

	slug, err := generateUniqueSlug(orgName)
	if err != nil {
		return RegisterResult{}, err
	}

	verifyID, err := newUUID()
	if err != nil {
		return RegisterResult{}, err
	}

	verifyToken, verifyTokenHash, err := generateTokenAndHash()
	if err != nil {
		return RegisterResult{}, fmt.Errorf("generate verification token: %w", err)
	}

	sessionID, err := newUUID()
	if err != nil {
		return RegisterResult{}, err
	}

	refreshToken, refreshTokenHash, err := generateTokenAndHash()
	if err != nil {
		return RegisterResult{}, fmt.Errorf("generate refresh token: %w", err)
	}

	now := time.Now().UTC()
	refreshExpires := now.Add(s.cfg.RefreshTokenTTL)
	verifyExpires := now.Add(s.cfg.EmailVerificationTTL)

	var (
		userRow authsqlc.User
		orgRow  authsqlc.Organization
	)

	err = s.repo.InTx(ctx, func(q authsqlc.Querier) error {
		var txErr error

		userRow, txErr = q.CreateUser(ctx, authsqlc.CreateUserParams{
			ID:           userID,
			Email:        email,
			PasswordHash: null.StringFrom(passwordHash),
			Name:         name,
		})
		if txErr != nil {
			if db.IsUniqueViolation(txErr) {
				return conflictError("email is already registered")
			}

			return fmt.Errorf("create user: %w", txErr)
		}

		if _, txErr = q.CreateEmailVerificationToken(ctx, authsqlc.CreateEmailVerificationTokenParams{
			ID:        verifyID,
			UserID:    userID,
			TokenHash: verifyTokenHash,
			ExpiresAt: pgtype.Timestamptz{Time: verifyExpires, Valid: true},
		}); txErr != nil {
			return fmt.Errorf("create email verification token: %w", txErr)
		}

		orgRow, txErr = q.CreateOrganization(ctx, authsqlc.CreateOrganizationParams{
			ID:   orgID,
			Name: orgName,
			Slug: slug,
		})
		if txErr != nil {
			if db.IsUniqueViolation(txErr) {
				return conflictError("organization slug already exists")
			}

			return fmt.Errorf("create organization: %w", txErr)
		}

		if _, txErr = q.CreateMembership(ctx, authsqlc.CreateMembershipParams{
			OrgID:  orgID,
			UserID: userID,
			Role:   RoleOwner,
		}); txErr != nil {
			return fmt.Errorf("create owner membership: %w", txErr)
		}

		if _, txErr = q.CreateSession(ctx, authsqlc.CreateSessionParams{
			ID:               sessionID,
			UserID:           userID,
			RefreshTokenHash: refreshTokenHash,
			ExpiresAt:        pgtype.Timestamptz{Time: refreshExpires, Valid: true},
			UserAgent:        optionalNullString(req.UserAgent),
			IPAddress:        optionalNullString(req.IPAddress),
		}); txErr != nil {
			return fmt.Errorf("create session: %w", txErr)
		}

		return nil
	})
	if err != nil {
		return RegisterResult{}, err
	}

	tokens, err := s.mintTokens(formatUUID(userID), formatUUID(sessionID), refreshToken, now, refreshExpires)
	if err != nil {
		return RegisterResult{}, err
	}

	verifyURL := s.appPublicURL + "/verify-email?token=" + url.QueryEscape(verifyToken)
	publishBestEffort(ctx, s.eventBus(), formatUUID(orgRow.ID), events.SubjectJobsEmailSend, func(env events.Envelope) any {
		return events.EmailJob{
			Envelope: env,
			To:       []string{email},
			Template: emailpkg.TemplateVerifyEmail,
			Data: map[string]any{
				"action_url": verifyURL,
				"org_name":   orgRow.Name,
				"expires_in": formatExpiryDuration(s.cfg.EmailVerificationTTL),
			},
		}
	})

	slog.InfoContext(ctx, "user registered",
		slog.String("user_id", formatUUID(userRow.ID)),
		slog.String("org_id", formatUUID(orgRow.ID)),
	)

	return RegisterResult{
		User:                   userFromRow(userRow),
		Organization:           orgFromRow(orgRow),
		Tokens:                 tokens,
		EmailVerificationToken: verifyToken,
	}, nil
}

// Login authenticates an email/password account and creates a new session.
func (s *AuthService) Login(ctx context.Context, req LoginRequest) (LoginResult, error) {
	email, err := normalizeAndValidateEmail(req.Email)
	if err != nil {
		return LoginResult{}, unauthorizedError("invalid email or password")
	}

	if req.Password == "" || len(req.Password) > maxPasswordBytes {
		return LoginResult{}, unauthorizedError("invalid email or password")
	}

	userRow, err := s.repo.GetUserByEmail(ctx, email)
	if err != nil {
		if db.IsNotFound(err) {
			s.verifyDummyPassword(ctx, req.Password)

			return LoginResult{}, unauthorizedError("invalid email or password")
		}

		return LoginResult{}, fmt.Errorf("get user by email: %w", err)
	}

	if !userRow.PasswordHash.Valid {
		s.verifyDummyPassword(ctx, req.Password)

		return LoginResult{}, unauthorizedError("invalid email or password")
	}

	matched, err := s.passwordHasher.Verify(req.Password, userRow.PasswordHash.String)
	if err != nil {
		return LoginResult{}, fmt.Errorf("verify password: %w", err)
	}
	if !matched {
		return LoginResult{}, unauthorizedError("invalid email or password")
	}

	tokens, err := s.createSessionAndTokens(ctx, userRow.ID, req.UserAgent, req.IPAddress)
	if err != nil {
		return LoginResult{}, err
	}

	orgs, err := s.listOrgsByUserUUID(ctx, userRow.ID)
	if err != nil {
		return LoginResult{}, err
	}

	slog.InfoContext(ctx, "user logged in",
		slog.String("user_id", formatUUID(userRow.ID)),
	)

	return LoginResult{
		User:          userFromRow(userRow),
		Tokens:        tokens,
		Organizations: orgs,
	}, nil
}

// RefreshToken rotates a valid refresh token atomically and returns a fresh
// access JWT and refresh token pair.
func (s *AuthService) RefreshToken(ctx context.Context, req RefreshTokenRequest) (AuthTokens, error) {
	rawToken := strings.TrimSpace(req.RefreshToken)
	if rawToken == "" {
		return AuthTokens{}, unauthorizedError("refresh token is required")
	}

	oldHash := sha256Hex(rawToken)

	newRefreshToken, newRefreshHash, err := generateTokenAndHash()
	if err != nil {
		return AuthTokens{}, fmt.Errorf("generate refresh token: %w", err)
	}

	now := time.Now().UTC()
	newExpires := now.Add(s.cfg.RefreshTokenTTL)

	var rotated authsqlc.Session

	err = s.repo.InTx(ctx, func(q authsqlc.Querier) error {
		session, txErr := q.GetSessionByRefreshTokenHashForUpdate(ctx, oldHash)
		if txErr != nil {
			if db.IsNotFound(txErr) {
				return unauthorizedError("invalid refresh token")
			}

			return fmt.Errorf("get session for refresh: %w", txErr)
		}

		if session.RevokedAt.Valid || !session.ExpiresAt.Valid || !session.ExpiresAt.Time.After(now) {
			return unauthorizedError("refresh token expired or revoked")
		}

		rotated, txErr = q.RotateSessionRefreshToken(ctx, authsqlc.RotateSessionRefreshTokenParams{
			ID:                 session.ID,
			RefreshTokenHash:   newRefreshHash,
			ExpiresAt:          pgtype.Timestamptz{Time: newExpires, Valid: true},
			RefreshTokenHash_2: oldHash,
		})
		if txErr != nil {
			if db.IsNotFound(txErr) {
				return unauthorizedError("refresh token already rotated or revoked")
			}

			return fmt.Errorf("rotate session refresh token: %w", txErr)
		}

		return nil
	})
	if err != nil {
		return AuthTokens{}, err
	}

	tokens, err := s.mintTokens(formatUUID(rotated.UserID), formatUUID(rotated.ID), newRefreshToken, now, newExpires)
	if err != nil {
		return AuthTokens{}, err
	}

	slog.InfoContext(ctx, "session refreshed",
		slog.String("user_id", formatUUID(rotated.UserID)),
		slog.String("session_id", formatUUID(rotated.ID)),
	)

	return tokens, nil
}

// Logout revokes the session identified by req.SessionID and/or req.RefreshToken.
func (s *AuthService) Logout(ctx context.Context, req LogoutRequest) error {
	sidStr := strings.TrimSpace(req.SessionID)
	rawRefresh := strings.TrimSpace(req.RefreshToken)

	if sidStr == "" && rawRefresh == "" {
		return validationError("session_id or refresh_token is required")
	}

	if sidStr != "" {
		sid, err := parseUUID("session_id", sidStr)
		if err != nil {
			return err
		}

		if _, err := s.repo.RevokeSession(ctx, sid); err != nil {
			return fmt.Errorf("revoke session: %w", err)
		}
	}

	userID := strings.TrimSpace(req.UserID)
	var refreshRevoked int64
	if rawRefresh != "" {
		uid, err := parseUUID("user_id", userID)
		if err != nil {
			return err
		}

		refreshRevoked, err = s.repo.RevokeSessionByRefreshTokenHash(ctx, authsqlc.RevokeSessionByRefreshTokenHashParams{
			RefreshTokenHash: sha256Hex(rawRefresh),
			UserID:           uid,
		})
		if err != nil {
			return fmt.Errorf("revoke session by refresh token: %w", err)
		}
	}

	invalidationKey := sidStr
	if invalidationKey == "" && refreshRevoked > 0 {
		invalidationKey = sha256Hex(rawRefresh)
	}
	if invalidationKey != "" {
		publishBestEffort(ctx, s.eventBus(), "", events.SubjectAuthInvalidated, func(env events.Envelope) any {
			return events.AuthInvalidatedEvent{
				Envelope: env,
				Kind:     "session",
				Key:      invalidationKey,
				UserID:   userID,
			}
		})
	}

	slog.InfoContext(ctx, "session logged out",
		slog.String("session_id", sidStr),
	)

	return nil
}

func (s *AuthService) eventBus() events.Bus {
	s.busMu.RLock()
	defer s.busMu.RUnlock()

	return s.bus
}

// CountOrgMembers returns the number of active memberships in orgID.
func (s *AuthService) CountOrgMembers(ctx context.Context, orgID string) (int64, error) {
	oid, err := parseUUID("org_id", orgID)
	if err != nil {
		return 0, err
	}

	count, err := s.repo.CountMembersByOrg(ctx, oid)
	if err != nil {
		return 0, fmt.Errorf("count org members: %w", err)
	}

	return count, nil
}

// OAuthCallback exchanges a GitHub or Google authorization code for user info,
// auto-linking to an existing account only when both emails are verified.
func (s *AuthService) OAuthCallback(ctx context.Context, req OAuthCallbackRequest) (OAuthCallbackResult, error) {
	provider := strings.ToLower(strings.TrimSpace(req.Provider))
	code := strings.TrimSpace(req.Code)
	state := strings.TrimSpace(req.State)
	redirectURI := strings.TrimSpace(req.RedirectURI)

	if code == "" {
		return OAuthCallbackResult{}, validationError("code is required")
	}
	if state == "" {
		return OAuthCallbackResult{}, validationError("state is required")
	}
	if redirectURI == "" {
		return OAuthCallbackResult{}, validationError("redirect_uri is required")
	}

	info, err := s.exchangeOAuthCode(ctx, provider, code, redirectURI)
	if err != nil {
		return OAuthCallbackResult{}, err
	}

	if info.ProviderUserID == "" {
		return OAuthCallbackResult{}, unauthorizedError("oauth provider returned empty user id")
	}

	var (
		userRow     authsqlc.User
		createdUser bool
	)

	err = s.repo.InTx(ctx, func(q authsqlc.Querier) error {
		acct, txErr := q.GetOAuthAccount(ctx, authsqlc.GetOAuthAccountParams{
			Provider:       provider,
			ProviderUserID: info.ProviderUserID,
		})
		if txErr == nil {
			userRow, txErr = q.GetUserByID(ctx, acct.UserID)
			if txErr != nil {
				return fmt.Errorf("get linked oauth user: %w", txErr)
			}

			return nil
		}
		if !db.IsNotFound(txErr) {
			return fmt.Errorf("get oauth account: %w", txErr)
		}

		if info.Email == "" {
			return validationError("oauth provider did not supply an email address")
		}

		email, emailErr := normalizeAndValidateEmail(info.Email)
		if emailErr != nil {
			return emailErr
		}

		existingUser, lookupErr := q.GetUserByEmail(ctx, email)
		switch {
		case lookupErr == nil:
			if !info.EmailVerified || !existingUser.EmailVerifiedAt.Valid {
				return conflictError("cannot auto-link oauth account without verified emails on both sides")
			}

			metadataJSON, metaErr := marshalOAuthMetadata(info.Metadata)
			if metaErr != nil {
				return metaErr
			}

			if _, txErr = q.CreateOAuthAccount(ctx, authsqlc.CreateOAuthAccountParams{
				Provider:       provider,
				ProviderUserID: info.ProviderUserID,
				UserID:         existingUser.ID,
				Metadata:       metadataJSON,
			}); txErr != nil {
				if db.IsUniqueViolation(txErr) {
					return conflictError("oauth account is already linked")
				}

				return fmt.Errorf("link oauth account: %w", txErr)
			}

			userRow = existingUser
			return nil
		case !db.IsNotFound(lookupErr):
			return fmt.Errorf("lookup user by oauth email: %w", lookupErr)
		}

		if !s.cfg.AllowSignup {
			return forbiddenError("signup is disabled")
		}

		newUserID, idErr := newUUID()
		if idErr != nil {
			return idErr
		}

		orgID, idErr := newUUID()
		if idErr != nil {
			return idErr
		}

		orgName := defaultOrgName(strings.TrimSpace(info.Name), email)
		slug, slugErr := generateUniqueSlug(orgName)
		if slugErr != nil {
			return slugErr
		}

		var emailVerifiedAt pgtype.Timestamptz
		if info.EmailVerified {
			emailVerifiedAt = pgtype.Timestamptz{Time: time.Now().UTC(), Valid: true}
		}

		userRow, txErr = q.CreateUser(ctx, authsqlc.CreateUserParams{
			ID:              newUserID,
			Email:           email,
			Name:            strings.TrimSpace(info.Name),
			EmailVerifiedAt: emailVerifiedAt,
		})
		if txErr != nil {
			if db.IsUniqueViolation(txErr) {
				return conflictError("email is already registered")
			}

			return fmt.Errorf("create oauth user: %w", txErr)
		}

		metadataJSON, metaErr := marshalOAuthMetadata(info.Metadata)
		if metaErr != nil {
			return metaErr
		}

		if _, txErr = q.CreateOAuthAccount(ctx, authsqlc.CreateOAuthAccountParams{
			Provider:       provider,
			ProviderUserID: info.ProviderUserID,
			UserID:         newUserID,
			Metadata:       metadataJSON,
		}); txErr != nil {
			return fmt.Errorf("create oauth account: %w", txErr)
		}

		if _, txErr = q.CreateOrganization(ctx, authsqlc.CreateOrganizationParams{
			ID:   orgID,
			Name: orgName,
			Slug: slug,
		}); txErr != nil {
			return fmt.Errorf("create oauth default organization: %w", txErr)
		}

		if _, txErr = q.CreateMembership(ctx, authsqlc.CreateMembershipParams{
			OrgID:  orgID,
			UserID: newUserID,
			Role:   RoleOwner,
		}); txErr != nil {
			return fmt.Errorf("create oauth owner membership: %w", txErr)
		}

		createdUser = true
		return nil
	})
	if err != nil {
		return OAuthCallbackResult{}, err
	}

	tokens, err := s.createSessionAndTokens(ctx, userRow.ID, req.UserAgent, req.IPAddress)
	if err != nil {
		return OAuthCallbackResult{}, err
	}

	orgs, err := s.listOrgsByUserUUID(ctx, userRow.ID)
	if err != nil {
		return OAuthCallbackResult{}, err
	}

	slog.InfoContext(ctx, "oauth login completed",
		slog.String("user_id", formatUUID(userRow.ID)),
		slog.String("provider", provider),
		slog.Bool("created_user", createdUser),
	)

	return OAuthCallbackResult{
		User:          userFromRow(userRow),
		Tokens:        tokens,
		Organizations: orgs,
		CreatedUser:   createdUser,
	}, nil
}

// VerifyEmail consumes a valid email verification token and stamps
// email_verified_at on the associated user.
func (s *AuthService) VerifyEmail(ctx context.Context, token string) (User, error) {
	rawToken := strings.TrimSpace(token)
	if rawToken == "" {
		return User{}, validationError("token is required")
	}

	tokenHash := sha256Hex(rawToken)
	now := time.Now().UTC()

	var userRow authsqlc.User

	err := s.repo.InTx(ctx, func(q authsqlc.Querier) error {
		verRow, txErr := q.GetEmailVerificationTokenByHashForUpdate(ctx, tokenHash)
		if txErr != nil {
			if db.IsNotFound(txErr) {
				return validationError("invalid or expired verification token")
			}

			return fmt.Errorf("get verification token: %w", txErr)
		}

		if verRow.UsedAt.Valid || !verRow.ExpiresAt.Valid || !verRow.ExpiresAt.Time.After(now) {
			return validationError("invalid or expired verification token")
		}

		affected, txErr := q.MarkEmailVerificationTokenUsed(ctx, verRow.ID)
		if txErr != nil {
			return fmt.Errorf("mark verification token used: %w", txErr)
		}
		if affected == 0 {
			return validationError("invalid or expired verification token")
		}

		userRow, txErr = q.MarkUserEmailVerified(ctx, verRow.UserID)
		if txErr != nil {
			return fmt.Errorf("mark user email verified: %w", txErr)
		}

		return nil
	})
	if err != nil {
		return User{}, err
	}

	slog.InfoContext(ctx, "email verified",
		slog.String("user_id", formatUUID(userRow.ID)),
	)

	return userFromRow(userRow), nil
}

// CreateOrg creates a new organization and assigns req.UserID as OWNER.
func (s *AuthService) CreateOrg(ctx context.Context, req CreateOrgRequest) (CreateOrgResult, error) {
	userID, err := parseUUID("user_id", req.UserID)
	if err != nil {
		return CreateOrgResult{}, err
	}

	name := strings.TrimSpace(req.Name)
	if name == "" {
		return CreateOrgResult{}, validationError("name is required")
	}

	slug := strings.ToLower(strings.TrimSpace(req.Slug))
	if slug == "" {
		slug, err = generateUniqueSlug(name)
		if err != nil {
			return CreateOrgResult{}, err
		}
	} else if !slugRegexp.MatchString(slug) {
		return CreateOrgResult{}, validationError("slug must contain lowercase letters, digits, or hyphens (1-63 chars)")
	}

	orgID, err := newUUID()
	if err != nil {
		return CreateOrgResult{}, err
	}

	var (
		orgRow authsqlc.Organization
		memRow authsqlc.Membership
	)

	err = s.repo.InTx(ctx, func(q authsqlc.Querier) error {
		var txErr error

		orgRow, txErr = q.CreateOrganization(ctx, authsqlc.CreateOrganizationParams{
			ID:   orgID,
			Name: name,
			Slug: slug,
		})
		if txErr != nil {
			if db.IsUniqueViolation(txErr) {
				return conflictError("organization slug already exists")
			}

			return fmt.Errorf("create organization: %w", txErr)
		}

		memRow, txErr = q.CreateMembership(ctx, authsqlc.CreateMembershipParams{
			OrgID:  orgID,
			UserID: userID,
			Role:   RoleOwner,
		})
		if txErr != nil {
			if db.IsForeignKeyViolation(txErr) {
				return notFoundError("user not found")
			}

			return fmt.Errorf("create owner membership: %w", txErr)
		}

		return nil
	})
	if err != nil {
		return CreateOrgResult{}, err
	}

	slog.InfoContext(ctx, "organization created",
		slog.String("org_id", formatUUID(orgRow.ID)),
		slog.String("user_id", formatUUID(userID)),
	)

	return CreateOrgResult{
		Organization: orgFromRow(orgRow),
		Membership:   membershipFromRow(memRow),
	}, nil
}

// ListOrgs returns all organizations and roles belonging to userID.
func (s *AuthService) ListOrgs(ctx context.Context, userID string) ([]OrganizationMembership, error) {
	uid, err := parseUUID("user_id", userID)
	if err != nil {
		return nil, err
	}

	return s.listOrgsByUserUUID(ctx, uid)
}

func (s *AuthService) listOrgsByUserUUID(ctx context.Context, userID pgtype.UUID) ([]OrganizationMembership, error) {
	rows, err := s.repo.ListOrganizationsForUser(ctx, userID)
	if err != nil {
		return nil, fmt.Errorf("list organizations for user: %w", err)
	}

	orgs := make([]OrganizationMembership, 0, len(rows))
	for _, row := range rows {
		orgs = append(orgs, OrganizationMembership{
			Organization: Organization{
				ID:        formatUUID(row.ID),
				Name:      row.Name,
				Slug:      row.Slug,
				CreatedAt: timestampToTime(row.CreatedAt),
			},
			Role:     row.Role,
			JoinedAt: timestampToTime(row.JoinedAt),
		})
	}

	return orgs, nil
}

// InviteMember creates a pending member invitation for req.OrgID after
// checking the optional MemberQuotaEnforcer.
func (s *AuthService) InviteMember(ctx context.Context, req InviteMemberRequest) (InviteMemberResult, error) {
	orgID, err := parseUUID("org_id", req.OrgID)
	if err != nil {
		return InviteMemberResult{}, err
	}

	email, err := normalizeAndValidateEmail(req.Email)
	if err != nil {
		return InviteMemberResult{}, err
	}

	role, err := s.validateRole(req.Role)
	if err != nil {
		return InviteMemberResult{}, err
	}

	orgRow, err := s.repo.GetOrganizationByID(ctx, orgID)
	if err != nil {
		if db.IsNotFound(err) {
			return InviteMemberResult{}, notFoundError("organization not found")
		}

		return InviteMemberResult{}, fmt.Errorf("get organization: %w", err)
	}

	if err := s.checkMemberQuota(ctx, formatUUID(orgID)); err != nil {
		return InviteMemberResult{}, err
	}

	invID, err := newUUID()
	if err != nil {
		return InviteMemberResult{}, err
	}

	rawToken, tokenHash, err := generateTokenAndHash()
	if err != nil {
		return InviteMemberResult{}, fmt.Errorf("generate invitation token: %w", err)
	}

	expiresAt := time.Now().UTC().Add(s.cfg.InvitationTTL)

	row, err := s.repo.CreateInvitation(ctx, authsqlc.CreateInvitationParams{
		ID:        invID,
		OrgID:     orgID,
		Email:     email,
		Role:      role,
		TokenHash: tokenHash,
		ExpiresAt: pgtype.Timestamptz{Time: expiresAt, Valid: true},
	})
	if err != nil {
		if db.IsForeignKeyViolation(err) {
			return InviteMemberResult{}, notFoundError("organization not found")
		}

		return InviteMemberResult{}, fmt.Errorf("create invitation: %w", err)
	}

	inviteURL := s.appPublicURL + "/accept-invite?token=" + url.QueryEscape(rawToken)
	publishBestEffort(ctx, s.eventBus(), formatUUID(row.OrgID), events.SubjectJobsEmailSend, func(env events.Envelope) any {
		return events.EmailJob{
			Envelope: env,
			To:       []string{row.Email},
			Template: emailpkg.TemplateOrgInvite,
			Data: map[string]any{
				"action_url": inviteURL,
				"org_name":   orgRow.Name,
				"role":       row.Role,
				"expires_in": formatExpiryDuration(s.cfg.InvitationTTL),
			},
		}
	})

	slog.InfoContext(ctx, "member invited",
		slog.String("org_id", formatUUID(row.OrgID)),
		slog.String("invitation_id", formatUUID(row.ID)),
		slog.String("role", row.Role),
	)

	return InviteMemberResult{
		Invitation: invitationFromRow(row),
		Token:      rawToken,
	}, nil
}

// AcceptInvitation validates req.Token, verifies the inviting email matches
// req.UserID's account, checks the optional MemberQuotaEnforcer, and creates
// the organization membership atomically.
func (s *AuthService) AcceptInvitation(ctx context.Context, req AcceptInvitationRequest) (AcceptInvitationResult, error) {
	userID, err := parseUUID("user_id", req.UserID)
	if err != nil {
		return AcceptInvitationResult{}, err
	}

	rawToken := strings.TrimSpace(req.Token)
	if rawToken == "" {
		return AcceptInvitationResult{}, validationError("token is required")
	}

	userRow, err := s.repo.GetUserByID(ctx, userID)
	if err != nil {
		if db.IsNotFound(err) {
			return AcceptInvitationResult{}, notFoundError("user not found")
		}

		return AcceptInvitationResult{}, fmt.Errorf("get user: %w", err)
	}

	tokenHash := sha256Hex(rawToken)
	now := time.Now().UTC()

	// Peek the invitation in a short transaction so we validate eligibility and
	// learn org_id without holding any DB transaction or row lock open across
	// external MemberQuotaEnforcer I/O.
	var peekedOrgID pgtype.UUID
	err = s.repo.InTx(ctx, func(q authsqlc.Querier) error {
		inv, txErr := q.GetInvitationByTokenHashForUpdate(ctx, tokenHash)
		if txErr != nil {
			if db.IsNotFound(txErr) {
				return validationError("invalid or expired invitation token")
			}

			return fmt.Errorf("get invitation: %w", txErr)
		}

		if inv.AcceptedAt.Valid || !inv.ExpiresAt.Valid || !inv.ExpiresAt.Time.After(now) {
			return validationError("invalid or expired invitation token")
		}

		if !strings.EqualFold(inv.Email, userRow.Email) {
			return forbiddenError("invitation email does not match authenticated user")
		}

		if _, memErr := q.GetMembership(ctx, authsqlc.GetMembershipParams{
			OrgID:  inv.OrgID,
			UserID: userID,
		}); memErr == nil {
			return conflictError("user is already a member of this organization")
		} else if !db.IsNotFound(memErr) {
			return fmt.Errorf("check existing membership: %w", memErr)
		}

		peekedOrgID = inv.OrgID

		return nil
	})
	if err != nil {
		return AcceptInvitationResult{}, err
	}

	// Serialize quota check + membership creation per org via an advisory lock
	// so concurrent invitation accepts cannot race past seat limits while also
	// keeping auth_db transactions closed during external quota calls.
	if quotaEnforcer := s.getMemberQuotaEnforcer(); quotaEnforcer != nil {
		unlock, lockErr := s.acquireOrgMemberLock(ctx, peekedOrgID)
		if lockErr != nil {
			return AcceptInvitationResult{}, lockErr
		}
		defer func() {
			if unlockErr := unlock(); unlockErr != nil {
				slog.WarnContext(ctx, "failed to release org member advisory lock",
					slog.String("org_id", formatUUID(peekedOrgID)),
					slog.Any("error", unlockErr),
				)
			}
		}()

		if quotaErr := quotaEnforcer.CheckAddMember(ctx, formatUUID(peekedOrgID)); quotaErr != nil {
			return AcceptInvitationResult{}, quotaErr
		}
	}

	var (
		orgRow authsqlc.Organization
		memRow authsqlc.Membership
	)

	err = s.repo.InTx(ctx, func(q authsqlc.Querier) error {
		// Lock organization before invitation to match UpdateMemberRole and
		// RemoveMember lock ordering.
		if _, txErr := q.LockOrganization(ctx, peekedOrgID); txErr != nil {
			if db.IsNotFound(txErr) {
				return notFoundError("organization not found")
			}

			return fmt.Errorf("lock organization: %w", txErr)
		}

		inv, txErr := q.GetInvitationByTokenHashForUpdate(ctx, tokenHash)
		if txErr != nil {
			if db.IsNotFound(txErr) {
				return validationError("invalid or expired invitation token")
			}

			return fmt.Errorf("get invitation: %w", txErr)
		}

		if inv.AcceptedAt.Valid || !inv.ExpiresAt.Valid || !inv.ExpiresAt.Time.After(now) {
			return validationError("invalid or expired invitation token")
		}

		if !strings.EqualFold(inv.Email, userRow.Email) {
			return forbiddenError("invitation email does not match authenticated user")
		}

		if inv.OrgID != peekedOrgID {
			return conflictError("invitation organization changed concurrently")
		}

		if _, memErr := q.GetMembership(ctx, authsqlc.GetMembershipParams{
			OrgID:  inv.OrgID,
			UserID: userID,
		}); memErr == nil {
			return conflictError("user is already a member of this organization")
		} else if !db.IsNotFound(memErr) {
			return fmt.Errorf("check existing membership: %w", memErr)
		}

		affected, txErr := q.MarkInvitationAccepted(ctx, inv.ID)
		if txErr != nil {
			return fmt.Errorf("mark invitation accepted: %w", txErr)
		}
		if affected == 0 {
			return validationError("invalid or expired invitation token")
		}

		memRow, txErr = q.CreateMembership(ctx, authsqlc.CreateMembershipParams{
			OrgID:  inv.OrgID,
			UserID: userID,
			Role:   inv.Role,
		})
		if txErr != nil {
			if db.IsUniqueViolation(txErr) {
				return conflictError("user is already a member of this organization")
			}

			return fmt.Errorf("create membership: %w", txErr)
		}

		orgRow, txErr = q.GetOrganizationByID(ctx, inv.OrgID)
		if txErr != nil {
			return fmt.Errorf("get organization: %w", txErr)
		}

		return nil
	})
	if err != nil {
		return AcceptInvitationResult{}, err
	}

	slog.InfoContext(ctx, "invitation accepted",
		slog.String("org_id", formatUUID(orgRow.ID)),
		slog.String("user_id", formatUUID(userID)),
		slog.String("role", memRow.Role),
	)

	return AcceptInvitationResult{
		Organization: orgFromRow(orgRow),
		Membership:   membershipFromRow(memRow),
	}, nil
}

// UpdateMemberRole updates a member's RBAC role while preventing the last OWNER
// in an organization from being demoted.
func (s *AuthService) UpdateMemberRole(ctx context.Context, req UpdateMemberRoleRequest) (Membership, error) {
	orgID, err := parseUUID("org_id", req.OrgID)
	if err != nil {
		return Membership{}, err
	}

	userID, err := parseUUID("user_id", req.UserID)
	if err != nil {
		return Membership{}, err
	}

	role, err := s.validateRole(req.Role)
	if err != nil {
		return Membership{}, err
	}

	var updated authsqlc.Membership

	err = s.repo.InTx(ctx, func(q authsqlc.Querier) error {
		if _, txErr := q.LockOrganization(ctx, orgID); txErr != nil {
			if db.IsNotFound(txErr) {
				return notFoundError("organization not found")
			}

			return fmt.Errorf("lock organization: %w", txErr)
		}

		current, txErr := q.GetMembership(ctx, authsqlc.GetMembershipParams{
			OrgID:  orgID,
			UserID: userID,
		})
		if txErr != nil {
			if db.IsNotFound(txErr) {
				return notFoundError("membership not found")
			}

			return fmt.Errorf("get membership: %w", txErr)
		}

		if current.Role == RoleOwner && role != RoleOwner {
			ownerCount, countErr := q.CountOrgOwners(ctx, orgID)
			if countErr != nil {
				return fmt.Errorf("count org owners: %w", countErr)
			}
			if ownerCount <= 1 {
				return conflictError("cannot demote the last organization owner")
			}
		}

		updated, txErr = q.UpdateMembershipRole(ctx, authsqlc.UpdateMembershipRoleParams{
			OrgID:  orgID,
			UserID: userID,
			Role:   role,
		})
		if txErr != nil {
			return fmt.Errorf("update membership role: %w", txErr)
		}

		return nil
	})
	if err != nil {
		return Membership{}, err
	}

	publishBestEffort(ctx, s.eventBus(), formatUUID(updated.OrgID), events.SubjectAuthInvalidated, func(env events.Envelope) any {
		return events.AuthInvalidatedEvent{
			Envelope: env,
			Kind:     "membership",
			UserID:   formatUUID(updated.UserID),
		}
	})

	slog.InfoContext(ctx, "member role updated",
		slog.String("org_id", formatUUID(updated.OrgID)),
		slog.String("user_id", formatUUID(updated.UserID)),
		slog.String("role", updated.Role),
	)

	return membershipFromRow(updated), nil
}

// RemoveMember removes a member from an organization while preventing removal
// of the last OWNER.
func (s *AuthService) RemoveMember(ctx context.Context, req RemoveMemberRequest) error {
	orgID, err := parseUUID("org_id", req.OrgID)
	if err != nil {
		return err
	}

	userID, err := parseUUID("user_id", req.UserID)
	if err != nil {
		return err
	}

	err = s.repo.InTx(ctx, func(q authsqlc.Querier) error {
		if _, txErr := q.LockOrganization(ctx, orgID); txErr != nil {
			if db.IsNotFound(txErr) {
				return notFoundError("organization not found")
			}

			return fmt.Errorf("lock organization: %w", txErr)
		}

		current, txErr := q.GetMembership(ctx, authsqlc.GetMembershipParams{
			OrgID:  orgID,
			UserID: userID,
		})
		if txErr != nil {
			if db.IsNotFound(txErr) {
				return notFoundError("membership not found")
			}

			return fmt.Errorf("get membership: %w", txErr)
		}

		if current.Role == RoleOwner {
			ownerCount, countErr := q.CountOrgOwners(ctx, orgID)
			if countErr != nil {
				return fmt.Errorf("count org owners: %w", countErr)
			}
			if ownerCount <= 1 {
				return conflictError("cannot remove the last organization owner")
			}
		}

		affected, txErr := q.DeleteMembership(ctx, authsqlc.DeleteMembershipParams{
			OrgID:  orgID,
			UserID: userID,
		})
		if txErr != nil {
			return fmt.Errorf("delete membership: %w", txErr)
		}
		if affected == 0 {
			return notFoundError("membership not found")
		}

		return nil
	})
	if err != nil {
		return err
	}

	publishBestEffort(ctx, s.eventBus(), formatUUID(orgID), events.SubjectAuthInvalidated, func(env events.Envelope) any {
		return events.AuthInvalidatedEvent{
			Envelope: env,
			Kind:     "membership",
			UserID:   formatUUID(userID),
		}
	})

	slog.InfoContext(ctx, "member removed",
		slog.String("org_id", formatUUID(orgID)),
		slog.String("user_id", formatUUID(userID)),
	)

	return nil
}

// CreateAPIKey issues a new scoped au_live_<32-byte-base62> API key, storing
// only its SHA-256 hash and returning the plaintext key exactly once.
//
// While the Connect-Go RBAC interceptor (pkg/middleware/auth.go) enforces
// per-RPC authorization at the transport boundary, CreateAPIKey also checks
// the creator's organization role against the requested scopes as
// defense-in-depth for direct service callers.
func (s *AuthService) CreateAPIKey(ctx context.Context, req CreateAPIKeyRequest) (CreateAPIKeyResult, error) {
	orgID, err := parseUUID("org_id", req.OrgID)
	if err != nil {
		return CreateAPIKeyResult{}, err
	}

	createdBy, err := parseUUID("created_by", req.CreatedBy)
	if err != nil {
		return CreateAPIKeyResult{}, err
	}

	name := strings.TrimSpace(req.Name)
	if name == "" {
		return CreateAPIKeyResult{}, validationError("name is required")
	}

	scopes, err := normalizeAndValidateScopes(req.Scopes)
	if err != nil {
		return CreateAPIKeyResult{}, err
	}

	if req.ExpiresAt != nil && !req.ExpiresAt.After(time.Now().UTC()) {
		return CreateAPIKeyResult{}, validationError("expires_at must be in the future")
	}

	userRow, err := s.repo.GetUserByID(ctx, createdBy)
	if err != nil {
		if db.IsNotFound(err) {
			return CreateAPIKeyResult{}, notFoundError("user not found")
		}

		return CreateAPIKeyResult{}, fmt.Errorf("get api key creator: %w", err)
	}

	if s.cfg.RequireVerifiedEmailForKeys && !userRow.EmailVerifiedAt.Valid {
		return CreateAPIKeyResult{}, forbiddenError("verified email is required to create api keys")
	}

	membership, err := s.repo.GetMembership(ctx, authsqlc.GetMembershipParams{
		OrgID:  orgID,
		UserID: createdBy,
	})
	if err != nil {
		if db.IsNotFound(err) {
			return CreateAPIKeyResult{}, forbiddenError("user is not a member of this organization")
		}

		return CreateAPIKeyResult{}, fmt.Errorf("verify organization membership: %w", err)
	}

	if err := s.authorizeAPIKeyScopes(membership.Role, scopes); err != nil {
		return CreateAPIKeyResult{}, err
	}

	keyID, err := newUUID()
	if err != nil {
		return CreateAPIKeyResult{}, err
	}

	plaintext, prefix, keyHash, err := generateAPIKey()
	if err != nil {
		return CreateAPIKeyResult{}, fmt.Errorf("generate api key: %w", err)
	}

	var expiresAt pgtype.Timestamptz
	if req.ExpiresAt != nil {
		expiresAt = pgtype.Timestamptz{Time: req.ExpiresAt.UTC(), Valid: true}
	}

	row, err := s.repo.CreateAPIKey(ctx, authsqlc.CreateAPIKeyParams{
		ID:        keyID,
		OrgID:     orgID,
		CreatedBy: createdBy,
		Name:      name,
		KeyPrefix: prefix,
		KeyHash:   keyHash,
		Scopes:    scopes,
		ExpiresAt: expiresAt,
	})
	if err != nil {
		if db.IsForeignKeyViolation(err) {
			return CreateAPIKeyResult{}, notFoundError("organization not found")
		}

		return CreateAPIKeyResult{}, fmt.Errorf("create api key: %w", err)
	}

	slog.InfoContext(ctx, "api key created",
		slog.String("org_id", formatUUID(row.OrgID)),
		slog.String("api_key_id", formatUUID(row.ID)),
		slog.String("created_by", formatUUID(createdBy)),
		slog.String("key_prefix", row.KeyPrefix),
	)

	return CreateAPIKeyResult{
		APIKey:       apiKeyFromRow(row),
		PlaintextKey: plaintext,
	}, nil
}

// ListAPIKeys returns non-secret metadata for all API keys belonging to orgID.
func (s *AuthService) ListAPIKeys(ctx context.Context, orgID string) ([]APIKey, error) {
	oid, err := parseUUID("org_id", orgID)
	if err != nil {
		return nil, err
	}

	rows, err := s.repo.ListAPIKeysByOrg(ctx, oid)
	if err != nil {
		return nil, fmt.Errorf("list api keys: %w", err)
	}

	keys := make([]APIKey, 0, len(rows))
	for _, row := range rows {
		keys = append(keys, apiKeyFromRow(row))
	}

	return keys, nil
}

// RevokeAPIKey marks an organization's API key as revoked.
func (s *AuthService) RevokeAPIKey(ctx context.Context, req RevokeAPIKeyRequest) (APIKey, error) {
	orgID, err := parseUUID("org_id", req.OrgID)
	if err != nil {
		return APIKey{}, err
	}

	keyID, err := parseUUID("api_key_id", req.APIKeyID)
	if err != nil {
		return APIKey{}, err
	}

	row, err := s.repo.RevokeAPIKey(ctx, authsqlc.RevokeAPIKeyParams{
		ID:    keyID,
		OrgID: orgID,
	})
	if err != nil {
		if db.IsNotFound(err) {
			existing, lookupErr := s.repo.GetAPIKeyByIDAndOrg(ctx, authsqlc.GetAPIKeyByIDAndOrgParams{
				ID:    keyID,
				OrgID: orgID,
			})
			if lookupErr == nil && existing.RevokedAt.Valid {
				return APIKey{}, conflictError("api key is already revoked")
			}

			return APIKey{}, notFoundError("api key not found")
		}

		return APIKey{}, fmt.Errorf("revoke api key: %w", err)
	}

	publishBestEffort(ctx, s.eventBus(), formatUUID(row.OrgID), events.SubjectAuthInvalidated, func(env events.Envelope) any {
		return events.AuthInvalidatedEvent{
			Envelope: env,
			Kind:     "api_key",
			Key:      row.KeyHash,
		}
	})

	slog.InfoContext(ctx, "api key revoked",
		slog.String("org_id", formatUUID(row.OrgID)),
		slog.String("api_key_id", formatUUID(row.ID)),
	)

	return apiKeyFromRow(row), nil
}

// StartDeviceAuth creates a pending 10-minute CLI device authorization record
// storing only the SHA-256 hash of device_code.
func (s *AuthService) StartDeviceAuth(ctx context.Context, clientName string) (StartDeviceAuthResult, error) {
	if len(s.encryptionKey) != secretbox.KeySize {
		return StartDeviceAuthResult{}, apperr.New(http.StatusServiceUnavailable, "device-code login is unavailable: encryption key is not configured", nil)
	}

	effectiveClient := strings.TrimSpace(clientName)
	if effectiveClient == "" {
		effectiveClient = defaultDeviceAuthClientName
	}
	if len([]rune(effectiveClient)) > maxDeviceAuthClientNameLen {
		return StartDeviceAuthResult{}, validationError(fmt.Sprintf("client_name must not exceed %d characters", maxDeviceAuthClientNameLen))
	}

	var (
		row        authsqlc.DeviceAuthCode
		deviceCode string
		userCode   string
	)

	for attempt := range maxDeviceCodeInsertAttempts {
		rawDeviceCode, deviceCodeHash, err := generateTokenAndHash()
		if err != nil {
			return StartDeviceAuthResult{}, fmt.Errorf("generate device code: %w", err)
		}

		candidateUserCode, err := generateDeviceUserCode()
		if err != nil {
			return StartDeviceAuthResult{}, fmt.Errorf("generate device user code: %w", err)
		}

		id, err := newUUID()
		if err != nil {
			return StartDeviceAuthResult{}, err
		}

		expiresAt := time.Now().UTC().Add(defaultDeviceAuthTTL)

		created, err := s.repo.CreateDeviceAuthCode(ctx, authsqlc.CreateDeviceAuthCodeParams{
			ID:             id,
			DeviceCodeHash: deviceCodeHash,
			UserCode:       candidateUserCode,
			ClientName:     effectiveClient,
			ExpiresAt:      pgtype.Timestamptz{Time: expiresAt, Valid: true},
		})
		if err != nil {
			if db.IsUniqueViolation(err) && attempt < maxDeviceCodeInsertAttempts-1 {
				continue
			}

			return StartDeviceAuthResult{}, fmt.Errorf("create device auth code: %w", err)
		}

		row = created
		deviceCode = rawDeviceCode
		userCode = candidateUserCode
		break
	}

	verificationURI := s.appPublicURL + "/cli/authorize"
	verificationURIComplete := verificationURI + "?code=" + url.QueryEscape(userCode)

	slog.InfoContext(ctx, "device auth started",
		slog.String("device_auth_id", formatUUID(row.ID)),
		slog.String("client_name", row.ClientName),
	)

	return StartDeviceAuthResult{
		DeviceCode:              deviceCode,
		UserCode:                userCode,
		VerificationURI:         verificationURI,
		VerificationURIComplete: verificationURIComplete,
		ExpiresInSeconds:        int32(defaultDeviceAuthTTL / time.Second),
		IntervalSeconds:         int32(defaultDeviceAuthInterval / time.Second),
	}, nil
}

// ApproveDeviceAuth approves or denies a pending CLI device login from an
// authenticated interactive organization member with DEVELOPER+ role. When
// approving, it mints a revocable au_live_... API key, encrypts it with
// ENCRYPTION_KEY for one-time retrieval by PollDeviceAuth, and updates both
// rows atomically.
func (s *AuthService) ApproveDeviceAuth(ctx context.Context, req ApproveDeviceAuthRequest) (ApproveDeviceAuthResult, error) {
	orgID, err := parseUUID("org_id", req.OrgID)
	if err != nil {
		return ApproveDeviceAuthResult{}, err
	}

	approvedBy, err := parseUUID("approved_by", req.ApprovedBy)
	if err != nil {
		return ApproveDeviceAuthResult{}, err
	}

	userCode, err := normalizeDeviceUserCode(req.UserCode)
	if err != nil {
		return ApproveDeviceAuthResult{}, err
	}

	membership, err := s.repo.GetMembership(ctx, authsqlc.GetMembershipParams{
		OrgID:  orgID,
		UserID: approvedBy,
	})
	if err != nil {
		if db.IsNotFound(err) {
			return ApproveDeviceAuthResult{}, forbiddenError("user is not a member of this organization")
		}

		return ApproveDeviceAuthResult{}, fmt.Errorf("verify organization membership: %w", err)
	}

	switch strings.ToUpper(strings.TrimSpace(membership.Role)) {
	case RoleDeveloper, RoleAdmin, RoleOwner:
	default:
		return ApproveDeviceAuthResult{}, forbiddenError(fmt.Sprintf("role %q is not authorized to approve cli logins", membership.Role))
	}

	now := time.Now().UTC()

	if !req.Approve {
		var deniedID pgtype.UUID
		err := s.repo.InTx(ctx, func(q authsqlc.Querier) error {
			row, txErr := q.GetDeviceAuthCodeByUserCodeForUpdate(ctx, userCode)
			if txErr != nil {
				if db.IsNotFound(txErr) {
					return notFoundError("invalid or expired device code")
				}

				return fmt.Errorf("get device auth code: %w", txErr)
			}

			if row.Status != DeviceAuthStatusPending {
				return conflictError("device code has already been processed")
			}
			if !row.ExpiresAt.Valid || !row.ExpiresAt.Time.After(now) {
				return validationError("device code has expired")
			}

			updated, txErr := q.DenyDeviceAuthCode(ctx, authsqlc.DenyDeviceAuthCodeParams{
				ID:         row.ID,
				OrgID:      orgID,
				ApprovedBy: approvedBy,
			})
			if txErr != nil {
				if db.IsNotFound(txErr) {
					return conflictError("device code is no longer pending")
				}

				return fmt.Errorf("deny device auth code: %w", txErr)
			}

			deniedID = updated.ID
			return nil
		})
		if err != nil {
			return ApproveDeviceAuthResult{}, err
		}

		slog.InfoContext(ctx, "device auth denied",
			slog.String("device_auth_id", formatUUID(deniedID)),
			slog.String("org_id", formatUUID(orgID)),
			slog.String("approved_by", formatUUID(approvedBy)),
		)

		return ApproveDeviceAuthResult{Status: DeviceAuthStatusDenied}, nil
	}

	if len(s.encryptionKey) != secretbox.KeySize {
		return ApproveDeviceAuthResult{}, apperr.New(http.StatusServiceUnavailable, "device-code login is unavailable: encryption key is not configured", nil)
	}

	rawScopes := req.Scopes
	if len(rawScopes) == 0 {
		rawScopes = []string{ScopeProxyWrite, ScopeRunsRead, ScopeRunsRollback}
	}
	scopes, err := normalizeAndValidateScopes(rawScopes)
	if err != nil {
		return ApproveDeviceAuthResult{}, err
	}

	userRow, err := s.repo.GetUserByID(ctx, approvedBy)
	if err != nil {
		if db.IsNotFound(err) {
			return ApproveDeviceAuthResult{}, notFoundError("user not found")
		}

		return ApproveDeviceAuthResult{}, fmt.Errorf("get approving user: %w", err)
	}

	if s.cfg.RequireVerifiedEmailForKeys && !userRow.EmailVerifiedAt.Valid {
		return ApproveDeviceAuthResult{}, forbiddenError("verified email is required to create api keys")
	}

	if err := s.authorizeAPIKeyScopes(membership.Role, scopes); err != nil {
		return ApproveDeviceAuthResult{}, err
	}

	keyID, err := newUUID()
	if err != nil {
		return ApproveDeviceAuthResult{}, err
	}

	plaintextKey, keyPrefix, keyHash, err := generateAPIKey()
	if err != nil {
		return ApproveDeviceAuthResult{}, fmt.Errorf("generate api key: %w", err)
	}

	encryptedKey, err := secretbox.Encrypt(s.encryptionKey, []byte(plaintextKey))
	if err != nil {
		return ApproveDeviceAuthResult{}, fmt.Errorf("encrypt device auth api key: %w", err)
	}

	var deviceAuthID pgtype.UUID

	err = s.repo.InTx(ctx, func(q authsqlc.Querier) error {
		row, txErr := q.GetDeviceAuthCodeByUserCodeForUpdate(ctx, userCode)
		if txErr != nil {
			if db.IsNotFound(txErr) {
				return notFoundError("invalid or expired device code")
			}

			return fmt.Errorf("get device auth code: %w", txErr)
		}

		if row.Status != DeviceAuthStatusPending {
			return conflictError("device code has already been processed")
		}
		if !row.ExpiresAt.Valid || !row.ExpiresAt.Time.After(now) {
			return validationError("device code has expired")
		}

		keyName := strings.TrimSpace(req.KeyName)
		if keyName == "" {
			keyName = "CLI (" + row.ClientName + ")"
		}

		if _, txErr = q.CreateAPIKey(ctx, authsqlc.CreateAPIKeyParams{
			ID:        keyID,
			OrgID:     orgID,
			CreatedBy: approvedBy,
			Name:      keyName,
			KeyPrefix: keyPrefix,
			KeyHash:   keyHash,
			Scopes:    scopes,
		}); txErr != nil {
			if db.IsForeignKeyViolation(txErr) {
				return notFoundError("organization not found")
			}

			return fmt.Errorf("create device auth api key: %w", txErr)
		}

		updated, txErr := q.ApproveDeviceAuthCode(ctx, authsqlc.ApproveDeviceAuthCodeParams{
			ID:              row.ID,
			OrgID:           orgID,
			ApprovedBy:      approvedBy,
			ApiKeyID:        keyID,
			EncryptedApiKey: encryptedKey,
		})
		if txErr != nil {
			if db.IsNotFound(txErr) {
				return conflictError("device code is no longer pending")
			}

			return fmt.Errorf("approve device auth code: %w", txErr)
		}

		deviceAuthID = updated.ID
		return nil
	})
	if err != nil {
		return ApproveDeviceAuthResult{}, err
	}

	slog.InfoContext(ctx, "device auth approved",
		slog.String("device_auth_id", formatUUID(deviceAuthID)),
		slog.String("org_id", formatUUID(orgID)),
		slog.String("approved_by", formatUUID(approvedBy)),
		slog.String("api_key_id", formatUUID(keyID)),
		slog.String("key_prefix", keyPrefix),
	)

	return ApproveDeviceAuthResult{
		Status:    DeviceAuthStatusApproved,
		APIKeyID:  formatUUID(keyID),
		KeyPrefix: keyPrefix,
	}, nil
}

// PollDeviceAuth checks the status of a pending CLI device login. On approval,
// it atomically marks the code CONSUMED, clears encrypted_api_key to NULL, and
// returns the decrypted API key exactly once. Subsequent polls return EXPIRED.
func (s *AuthService) PollDeviceAuth(ctx context.Context, deviceCode string) (PollDeviceAuthResult, error) {
	rawCode := strings.TrimSpace(deviceCode)
	if rawCode == "" {
		return PollDeviceAuthResult{}, validationError("device_code is required")
	}

	codeHash := sha256Hex(rawCode)
	now := time.Now().UTC()

	var (
		res          PollDeviceAuthResult
		deviceAuthID string
		consumed     bool
	)

	err := s.repo.InTx(ctx, func(q authsqlc.Querier) error {
		row, txErr := q.GetDeviceAuthCodeByHashForUpdate(ctx, codeHash)
		if txErr != nil {
			if db.IsNotFound(txErr) {
				res = PollDeviceAuthResult{Status: DeviceAuthStatusExpired}
				return nil
			}

			return fmt.Errorf("get device auth code: %w", txErr)
		}

		deviceAuthID = formatUUID(row.ID)

		switch row.Status {
		case DeviceAuthStatusPending:
			if !row.ExpiresAt.Valid || !row.ExpiresAt.Time.After(now) {
				if _, expErr := q.ExpireDeviceAuthCode(ctx, row.ID); expErr != nil {
					return fmt.Errorf("expire device auth code: %w", expErr)
				}
				res = PollDeviceAuthResult{Status: DeviceAuthStatusExpired}
				return nil
			}

			res = PollDeviceAuthResult{Status: DeviceAuthStatusPending}
			return nil

		case DeviceAuthStatusDenied:
			res = PollDeviceAuthResult{Status: DeviceAuthStatusDenied}
			return nil

		case DeviceAuthStatusConsumed, DeviceAuthStatusExpired:
			res = PollDeviceAuthResult{Status: DeviceAuthStatusExpired}
			return nil

		case DeviceAuthStatusApproved:
			if !row.ExpiresAt.Valid || !row.ExpiresAt.Time.After(now) {
				if _, expErr := q.ExpireDeviceAuthCode(ctx, row.ID); expErr != nil {
					return fmt.Errorf("expire device auth code: %w", expErr)
				}
				res = PollDeviceAuthResult{Status: DeviceAuthStatusExpired}
				return nil
			}

			if len(row.EncryptedApiKey) == 0 {
				res = PollDeviceAuthResult{Status: DeviceAuthStatusExpired}
				return nil
			}

			if len(s.encryptionKey) != secretbox.KeySize {
				return apperr.New(http.StatusServiceUnavailable, "device-code login is unavailable: encryption key is not configured", nil)
			}

			plaintext, decErr := secretbox.Decrypt(s.encryptionKey, row.EncryptedApiKey)
			if decErr != nil {
				return fmt.Errorf("decrypt device auth api key: %w", decErr)
			}

			affected, consErr := q.ConsumeDeviceAuthCode(ctx, row.ID)
			if consErr != nil {
				return fmt.Errorf("consume device auth code: %w", consErr)
			}
			if affected == 0 {
				res = PollDeviceAuthResult{Status: DeviceAuthStatusExpired}
				return nil
			}

			var keyPrefix string
			if row.ApiKeyID.Valid && row.OrgID.Valid {
				apiKeyRow, keyErr := q.GetAPIKeyByIDAndOrg(ctx, authsqlc.GetAPIKeyByIDAndOrgParams{
					ID:    row.ApiKeyID,
					OrgID: row.OrgID,
				})
				if keyErr == nil {
					keyPrefix = apiKeyRow.KeyPrefix
				} else if !db.IsNotFound(keyErr) {
					return fmt.Errorf("lookup device auth api key metadata: %w", keyErr)
				}
			}

			consumed = true
			res = PollDeviceAuthResult{
				Status:    DeviceAuthStatusApproved,
				APIKey:    string(plaintext),
				OrgID:     formatUUID(row.OrgID),
				KeyPrefix: keyPrefix,
			}
			return nil

		default:
			res = PollDeviceAuthResult{Status: DeviceAuthStatusExpired}
			return nil
		}
	})
	if err != nil {
		return PollDeviceAuthResult{}, err
	}

	if consumed {
		slog.InfoContext(ctx, "device auth consumed",
			slog.String("device_auth_id", deviceAuthID),
			slog.String("org_id", res.OrgID),
			slog.String("key_prefix", res.KeyPrefix),
		)
	}

	return res, nil
}

// AuthenticateBearer validates a bearer token (either an au_live_... API key
// or an access JWT) and resolves the resulting AuthPrincipal. When
// requestedOrgID is non-empty, API keys must belong to that organization and
// JWT callers must hold an active membership in it.
func (s *AuthService) AuthenticateBearer(ctx context.Context, token, requestedOrgID string) (AuthPrincipal, error) {
	rawToken := strings.TrimSpace(token)
	if rawToken == "" {
		return AuthPrincipal{}, unauthorizedError("bearer token is required")
	}

	requestedOrg := strings.TrimSpace(requestedOrgID)

	if strings.HasPrefix(rawToken, APIKeyPrefixAny) {
		return s.authenticateAPIKey(ctx, rawToken, requestedOrg)
	}

	return s.authenticateJWT(ctx, rawToken, requestedOrg)
}

func (s *AuthService) authenticateAPIKey(ctx context.Context, rawKey, requestedOrg string) (AuthPrincipal, error) {
	if !strings.HasPrefix(rawKey, APIKeyPrefixLive) {
		return AuthPrincipal{}, unauthorizedError("invalid api key")
	}

	keyRow, err := s.repo.GetAPIKeyByHash(ctx, sha256Hex(rawKey))
	if err != nil {
		if db.IsNotFound(err) {
			return AuthPrincipal{}, unauthorizedError("invalid api key")
		}

		return AuthPrincipal{}, fmt.Errorf("lookup api key: %w", err)
	}

	now := time.Now().UTC()
	if keyRow.RevokedAt.Valid {
		return AuthPrincipal{}, unauthorizedError("api key has been revoked")
	}
	if keyRow.ExpiresAt.Valid && !keyRow.ExpiresAt.Time.After(now) {
		return AuthPrincipal{}, unauthorizedError("api key has expired")
	}

	if requestedOrg != "" {
		reqOrgUUID, parseErr := parseUUID("org_id", requestedOrg)
		if parseErr != nil {
			return AuthPrincipal{}, parseErr
		}
		if reqOrgUUID != keyRow.OrgID {
			return AuthPrincipal{}, forbiddenError("api key is not authorized for the requested organization")
		}
	}

	touchCtx, cancel := persistContext(ctx)
	if touchErr := s.repo.TouchAPIKeyLastUsed(touchCtx, keyRow.ID); touchErr != nil {
		slog.WarnContext(ctx, "failed to update api key last_used_at",
			slog.String("api_key_id", formatUUID(keyRow.ID)),
			slog.Any("error", touchErr),
		)
	}
	cancel()

	return AuthPrincipal{
		UserID:     formatUUID(keyRow.CreatedBy),
		OrgID:      formatUUID(keyRow.OrgID),
		Scopes:     slices.Clone(keyRow.Scopes),
		AuthMethod: AuthMethodAPIKey,
	}, nil
}

func (s *AuthService) authenticateJWT(ctx context.Context, rawToken, requestedOrg string) (AuthPrincipal, error) {
	claims, isInternal, err := s.verifyJWT(rawToken, time.Now().UTC())
	if err != nil {
		// Only delegate to custom authenticators when the token is not a
		// validly-signed internal JWT (for example, an external RS256 OIDC
		// token or opaque MFA/SAML token). Expired internal tokens stay
		// rejected here.
		if !isInternal {
			if principal, customErr := s.authenticateCustom(ctx, rawToken, requestedOrg); customErr != nil {
				return AuthPrincipal{}, customErr
			} else if principal != nil {
				return *principal, nil
			}
		}

		return AuthPrincipal{}, err
	}

	userID, err := parseUUID("user_id", claims.Sub)
	if err != nil {
		return AuthPrincipal{}, unauthorizedError("invalid access token")
	}

	sessionID, err := parseUUID("session_id", claims.Sid)
	if err != nil {
		return AuthPrincipal{}, unauthorizedError("invalid access token")
	}

	session, err := s.repo.GetSessionByID(ctx, sessionID)
	if err != nil {
		if db.IsNotFound(err) {
			return AuthPrincipal{}, unauthorizedError("session not found")
		}

		return AuthPrincipal{}, fmt.Errorf("lookup session: %w", err)
	}

	now := time.Now().UTC()
	if session.UserID != userID || session.RevokedAt.Valid || !session.ExpiresAt.Valid || !session.ExpiresAt.Time.After(now) {
		return AuthPrincipal{}, unauthorizedError("session expired or revoked")
	}

	principal := AuthPrincipal{
		UserID:     formatUUID(userID),
		SessionID:  formatUUID(sessionID),
		AuthMethod: AuthMethodJWT,
	}

	if requestedOrg == "" {
		return principal, nil
	}

	orgID, err := parseUUID("org_id", requestedOrg)
	if err != nil {
		return AuthPrincipal{}, err
	}

	membership, err := s.repo.GetMembership(ctx, authsqlc.GetMembershipParams{
		OrgID:  orgID,
		UserID: userID,
	})
	if err != nil {
		if db.IsNotFound(err) {
			return AuthPrincipal{}, forbiddenError("user is not a member of the requested organization")
		}

		return AuthPrincipal{}, fmt.Errorf("lookup membership: %w", err)
	}

	principal.OrgID = formatUUID(orgID)
	principal.Role = membership.Role

	return principal, nil
}

func (s *AuthService) authenticateCustom(ctx context.Context, rawToken, requestedOrg string) (*AuthPrincipal, error) {
	for _, authenticator := range s.tokenAuthenticators {
		principal, err := authenticator.Authenticate(ctx, rawToken, requestedOrg)
		if err != nil {
			return nil, err
		}
		if principal != nil {
			return principal, nil
		}
	}

	return nil, nil
}

// BootstrapAdmin idempotently seeds the initial verified OWNER account and
// default organization when auth_db has no users yet.
func (s *AuthService) BootstrapAdmin(ctx context.Context, email, password, orgName string) (BootstrapAdminResult, error) {
	normalizedEmail, err := normalizeAndValidateEmail(email)
	if err != nil {
		return BootstrapAdminResult{}, err
	}

	if err := validatePassword(password); err != nil {
		return BootstrapAdminResult{}, err
	}

	trimmedOrgName := strings.TrimSpace(orgName)
	if trimmedOrgName == "" {
		trimmedOrgName = "Default"
	}

	unlock, locked, err := s.repo.TryAdvisoryLock(ctx, bootstrapAdvisoryLockKey)
	if err != nil {
		return BootstrapAdminResult{}, fmt.Errorf("acquire bootstrap advisory lock: %w", err)
	}
	if !locked {
		return BootstrapAdminResult{}, nil
	}
	defer func() {
		if unlockErr := unlock(); unlockErr != nil {
			slog.WarnContext(ctx, "failed to release bootstrap advisory lock",
				slog.Any("error", unlockErr),
			)
		}
	}()

	count, err := s.repo.CountUsers(ctx)
	if err != nil {
		return BootstrapAdminResult{}, fmt.Errorf("count users: %w", err)
	}
	if count > 0 {
		existing, lookupErr := s.repo.GetUserByEmail(ctx, normalizedEmail)
		if lookupErr != nil {
			if db.IsNotFound(lookupErr) {
				return BootstrapAdminResult{}, nil
			}

			return BootstrapAdminResult{}, fmt.Errorf("get existing bootstrap admin: %w", lookupErr)
		}

		var org Organization
		orgs, listErr := s.listOrgsByUserUUID(ctx, existing.ID)
		if listErr != nil {
			return BootstrapAdminResult{}, listErr
		}
		if len(orgs) > 0 {
			org = orgs[0].Organization
		}

		return BootstrapAdminResult{
			User:         userFromRow(existing),
			Organization: org,
			Created:      false,
		}, nil
	}

	passwordHash, err := s.passwordHasher.Hash(password)
	if err != nil {
		return BootstrapAdminResult{}, fmt.Errorf("hash bootstrap password: %w", err)
	}

	userID, err := newUUID()
	if err != nil {
		return BootstrapAdminResult{}, err
	}

	orgID, err := newUUID()
	if err != nil {
		return BootstrapAdminResult{}, err
	}

	slug, err := generateUniqueSlug(trimmedOrgName)
	if err != nil {
		return BootstrapAdminResult{}, err
	}

	var (
		userRow authsqlc.User
		orgRow  authsqlc.Organization
	)

	err = s.repo.InTx(ctx, func(q authsqlc.Querier) error {
		var txErr error

		userRow, txErr = q.CreateUser(ctx, authsqlc.CreateUserParams{
			ID:              userID,
			Email:           normalizedEmail,
			PasswordHash:    null.StringFrom(passwordHash),
			Name:            "Admin",
			EmailVerifiedAt: pgtype.Timestamptz{Time: time.Now().UTC(), Valid: true},
		})
		if txErr != nil {
			return fmt.Errorf("create bootstrap user: %w", txErr)
		}

		orgRow, txErr = q.CreateOrganization(ctx, authsqlc.CreateOrganizationParams{
			ID:   orgID,
			Name: trimmedOrgName,
			Slug: slug,
		})
		if txErr != nil {
			return fmt.Errorf("create bootstrap organization: %w", txErr)
		}

		if _, txErr = q.CreateMembership(ctx, authsqlc.CreateMembershipParams{
			OrgID:  orgID,
			UserID: userID,
			Role:   RoleOwner,
		}); txErr != nil {
			return fmt.Errorf("create bootstrap owner membership: %w", txErr)
		}

		return nil
	})
	if err != nil {
		return BootstrapAdminResult{}, err
	}

	slog.InfoContext(ctx, "bootstrap admin created",
		slog.String("user_id", formatUUID(userRow.ID)),
		slog.String("org_id", formatUUID(orgRow.ID)),
	)

	return BootstrapAdminResult{
		User:         userFromRow(userRow),
		Organization: orgFromRow(orgRow),
		Created:      true,
	}, nil
}

func (s *AuthService) createSessionAndTokens(ctx context.Context, userID pgtype.UUID, userAgent, ipAddress string) (AuthTokens, error) {
	sessionID, err := newUUID()
	if err != nil {
		return AuthTokens{}, err
	}

	refreshToken, refreshHash, err := generateTokenAndHash()
	if err != nil {
		return AuthTokens{}, fmt.Errorf("generate refresh token: %w", err)
	}

	now := time.Now().UTC()
	refreshExpires := now.Add(s.cfg.RefreshTokenTTL)

	if _, err := s.repo.CreateSession(ctx, authsqlc.CreateSessionParams{
		ID:               sessionID,
		UserID:           userID,
		RefreshTokenHash: refreshHash,
		ExpiresAt:        pgtype.Timestamptz{Time: refreshExpires, Valid: true},
		UserAgent:        optionalNullString(userAgent),
		IPAddress:        optionalNullString(ipAddress),
	}); err != nil {
		return AuthTokens{}, fmt.Errorf("create session: %w", err)
	}

	return s.mintTokens(formatUUID(userID), formatUUID(sessionID), refreshToken, now, refreshExpires)
}

func (s *AuthService) mintTokens(userID, sessionID, refreshToken string, now, refreshExpires time.Time) (AuthTokens, error) {
	accessExpires := now.Add(s.cfg.AccessTokenTTL)

	accessToken, err := s.signJWT(jwtClaims{
		Sub: userID,
		Sid: sessionID,
		Iat: now.Unix(),
		Exp: accessExpires.Unix(),
	})
	if err != nil {
		return AuthTokens{}, fmt.Errorf("sign access jwt: %w", err)
	}

	return AuthTokens{
		AccessToken:      accessToken,
		RefreshToken:     refreshToken,
		AccessExpiresAt:  accessExpires,
		RefreshExpiresAt: refreshExpires,
	}, nil
}

func (s *AuthService) signJWT(claims jwtClaims) (string, error) {
	headerJSON, err := json.Marshal(jwtHeader{Alg: "HS256", Typ: "JWT"})
	if err != nil {
		return "", fmt.Errorf("marshal jwt header: %w", err)
	}

	claimsJSON, err := json.Marshal(claims)
	if err != nil {
		return "", fmt.Errorf("marshal jwt claims: %w", err)
	}

	signingInput := base64.RawURLEncoding.EncodeToString(headerJSON) + "." +
		base64.RawURLEncoding.EncodeToString(claimsJSON)

	mac := hmac.New(sha256.New, s.jwtKey)
	mac.Write([]byte(signingInput))

	return signingInput + "." + base64.RawURLEncoding.EncodeToString(mac.Sum(nil)), nil
}

func (s *AuthService) verifyJWT(token string, now time.Time) (claims jwtClaims, isInternal bool, err error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return jwtClaims{}, false, unauthorizedError("invalid access token")
	}

	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return jwtClaims{}, false, unauthorizedError("invalid access token")
	}

	mac := hmac.New(sha256.New, s.jwtKey)
	mac.Write([]byte(parts[0] + "." + parts[1]))
	if !hmac.Equal(sig, mac.Sum(nil)) {
		return jwtClaims{}, false, unauthorizedError("invalid access token signature")
	}

	headerBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return jwtClaims{}, false, unauthorizedError("invalid access token header")
	}

	var header jwtHeader
	if err := json.Unmarshal(headerBytes, &header); err != nil {
		return jwtClaims{}, false, unauthorizedError("invalid access token header")
	}
	if header.Alg != "HS256" || (header.Typ != "" && header.Typ != "JWT") {
		return jwtClaims{}, false, unauthorizedError("unsupported access token algorithm")
	}

	claimsBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return jwtClaims{}, true, unauthorizedError("invalid access token claims")
	}

	if err := json.Unmarshal(claimsBytes, &claims); err != nil {
		return jwtClaims{}, true, unauthorizedError("invalid access token claims")
	}

	nowUnix := now.Unix()
	if claims.Sub == "" || claims.Sid == "" || claims.Exp <= nowUnix || claims.Iat > nowUnix+jwtClockSkewSeconds {
		return jwtClaims{}, true, unauthorizedError("access token expired or invalid")
	}

	return claims, true, nil
}

func (s *AuthService) exchangeOAuthCode(ctx context.Context, provider, code, redirectURI string) (OAuthIdentity, error) {
	p, ok := s.oauthProviders[provider]
	if !ok {
		return OAuthIdentity{}, validationError(fmt.Sprintf("unsupported oauth provider %q", provider))
	}

	return p.Exchange(ctx, code, redirectURI)
}

type gitHubOAuthProvider struct {
	clientID     string
	clientSecret string
	tokenURL     string
	userURL      string
	emailsURL    string
	httpClient   *http.Client
}

func (p *gitHubOAuthProvider) Name() string {
	return OAuthProviderGitHub
}

func (p *gitHubOAuthProvider) Exchange(ctx context.Context, code, redirectURI string) (OAuthIdentity, error) {
	if p.clientID == "" || p.clientSecret == "" {
		return OAuthIdentity{}, apperr.New(http.StatusServiceUnavailable, "github oauth is not configured", apperr.ErrValidation)
	}

	form := url.Values{
		"client_id":     {p.clientID},
		"client_secret": {p.clientSecret},
		"code":          {code},
		"redirect_uri":  {redirectURI},
	}

	var tokenResp struct {
		AccessToken string `json:"access_token"`
		Error       string `json:"error"`
	}
	if err := postOAuthFormJSON(ctx, p.httpClient, p.tokenURL, form, &tokenResp); err != nil {
		return OAuthIdentity{}, fmt.Errorf("exchange github oauth code: %w", err)
	}
	if tokenResp.Error != "" || tokenResp.AccessToken == "" {
		return OAuthIdentity{}, unauthorizedError("github oauth code exchange failed")
	}

	var ghUser struct {
		ID    int64  `json:"id"`
		Login string `json:"login"`
		Name  string `json:"name"`
		Email string `json:"email"`
	}
	if err := getOAuthBearerJSON(ctx, p.httpClient, p.userURL, tokenResp.AccessToken, "application/vnd.github+json", &ghUser); err != nil {
		return OAuthIdentity{}, fmt.Errorf("fetch github user profile: %w", err)
	}
	if ghUser.ID == 0 {
		return OAuthIdentity{}, unauthorizedError("github oauth returned invalid user id")
	}

	var ghEmails []struct {
		Email    string `json:"email"`
		Primary  bool   `json:"primary"`
		Verified bool   `json:"verified"`
	}
	if err := getOAuthBearerJSON(ctx, p.httpClient, p.emailsURL, tokenResp.AccessToken, "application/vnd.github+json", &ghEmails); err != nil {
		return OAuthIdentity{}, fmt.Errorf("fetch github user emails: %w", err)
	}

	var (
		email         string
		emailVerified bool
	)
	for _, entry := range ghEmails {
		if entry.Primary && entry.Verified && entry.Email != "" {
			email = entry.Email
			emailVerified = true
			break
		}
		if entry.Verified && entry.Email != "" && !emailVerified {
			email = entry.Email
			emailVerified = true
		}
		if email == "" && entry.Primary && entry.Email != "" {
			email = entry.Email
		}
	}
	if email == "" {
		email = ghUser.Email
	}

	name := strings.TrimSpace(ghUser.Name)
	if name == "" {
		name = strings.TrimSpace(ghUser.Login)
	}

	var meta map[string]any
	if ghUser.Login != "" {
		meta = map[string]any{"login": ghUser.Login}
	}

	return OAuthIdentity{
		ProviderUserID: strconv.FormatInt(ghUser.ID, 10),
		Email:          email,
		EmailVerified:  emailVerified,
		Name:           name,
		Metadata:       meta,
	}, nil
}

type googleOAuthProvider struct {
	clientID     string
	clientSecret string
	tokenURL     string
	userURL      string
	httpClient   *http.Client
}

func (p *googleOAuthProvider) Name() string {
	return OAuthProviderGoogle
}

func (p *googleOAuthProvider) Exchange(ctx context.Context, code, redirectURI string) (OAuthIdentity, error) {
	if p.clientID == "" || p.clientSecret == "" {
		return OAuthIdentity{}, apperr.New(http.StatusServiceUnavailable, "google oauth is not configured", apperr.ErrValidation)
	}

	form := url.Values{
		"client_id":     {p.clientID},
		"client_secret": {p.clientSecret},
		"code":          {code},
		"redirect_uri":  {redirectURI},
		"grant_type":    {"authorization_code"},
	}

	var tokenResp struct {
		AccessToken string `json:"access_token"`
		Error       string `json:"error"`
	}
	if err := postOAuthFormJSON(ctx, p.httpClient, p.tokenURL, form, &tokenResp); err != nil {
		return OAuthIdentity{}, fmt.Errorf("exchange google oauth code: %w", err)
	}
	if tokenResp.Error != "" || tokenResp.AccessToken == "" {
		return OAuthIdentity{}, unauthorizedError("google oauth code exchange failed")
	}

	var googleUser struct {
		Sub           string `json:"sub"`
		Email         string `json:"email"`
		EmailVerified bool   `json:"email_verified"`
		Name          string `json:"name"`
	}
	if err := getOAuthBearerJSON(ctx, p.httpClient, p.userURL, tokenResp.AccessToken, "application/json", &googleUser); err != nil {
		return OAuthIdentity{}, fmt.Errorf("fetch google user profile: %w", err)
	}

	return OAuthIdentity{
		ProviderUserID: strings.TrimSpace(googleUser.Sub),
		Email:          googleUser.Email,
		EmailVerified:  googleUser.EmailVerified,
		Name:           strings.TrimSpace(googleUser.Name),
	}, nil
}

func postOAuthFormJSON(ctx context.Context, client *http.Client, endpoint string, form url.Values, out any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return fmt.Errorf("build oauth token request: %w", err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")

	return doOAuthJSONRequest(client, req, out)
}

func getOAuthBearerJSON(ctx context.Context, client *http.Client, endpoint, accessToken, accept string, out any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return fmt.Errorf("build oauth profile request: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+accessToken)
	req.Header.Set("Accept", accept)
	req.Header.Set("User-Agent", "monitoring-auth")

	return doOAuthJSONRequest(client, req, out)
}

func doOAuthJSONRequest(client *http.Client, req *http.Request, out any) error {
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("oauth http request: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxOAuthResponseBytes))
	if err != nil {
		return fmt.Errorf("read oauth response: %w", err)
	}

	if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
		return unauthorizedError(fmt.Sprintf("oauth provider returned status %d", resp.StatusCode))
	}

	if err := json.Unmarshal(body, out); err != nil {
		return fmt.Errorf("decode oauth response: %w", err)
	}

	return nil
}

func marshalOAuthMetadata(meta map[string]any) ([]byte, error) {
	if len(meta) == 0 {
		return []byte("{}"), nil
	}

	raw, err := json.Marshal(meta)
	if err != nil {
		return nil, fmt.Errorf("marshal oauth metadata: %w", err)
	}

	return raw, nil
}

// Argon2idHasher implements PasswordHasher using Argon2id and PHC string encoding.
type Argon2idHasher struct {
	MemoryKiB   uint32
	Iterations  uint32
	Parallelism uint8
	SaltLen     int
	KeyLen      uint32
}

// NewArgon2idHasher returns an Argon2idHasher configured with OWASP-aligned
// default parameters.
func NewArgon2idHasher() *Argon2idHasher {
	return &Argon2idHasher{
		MemoryKiB:   argonMemoryKiB,
		Iterations:  argonIterations,
		Parallelism: argonParallelism,
		SaltLen:     argonSaltLen,
		KeyLen:      argonKeyLen,
	}
}

// Hash hashes password with a random salt and encodes it in PHC string format.
func (h *Argon2idHasher) Hash(password string) (string, error) {
	if h == nil || h.MemoryKiB == 0 || h.Iterations == 0 || h.Parallelism == 0 || h.SaltLen <= 0 || h.KeyLen == 0 {
		return "", errors.New("auth: invalid argon2id hasher parameters")
	}

	salt := make([]byte, h.SaltLen)
	if _, err := rand.Read(salt); err != nil {
		return "", fmt.Errorf("generate password salt: %w", err)
	}

	hash := argon2.IDKey([]byte(password), salt, h.Iterations, h.MemoryKiB, h.Parallelism, h.KeyLen)

	return fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s",
		argon2.Version,
		h.MemoryKiB,
		h.Iterations,
		h.Parallelism,
		base64.RawStdEncoding.EncodeToString(salt),
		base64.RawStdEncoding.EncodeToString(hash),
	), nil
}

// Verify checks password against a PHC-encoded Argon2id hash using
// constant-time comparison.
func (*Argon2idHasher) Verify(password, encoded string) (bool, error) {
	parts := strings.Split(encoded, "$")
	if len(parts) != 6 || parts[1] != "argon2id" {
		return false, errors.New("auth: invalid argon2id hash format")
	}

	var version int
	if _, err := fmt.Sscanf(parts[2], "v=%d", &version); err != nil || version != argon2.Version {
		return false, errors.New("auth: unsupported argon2id hash version")
	}

	var (
		memory      uint32
		iterations  uint32
		parallelism uint8
	)
	if _, err := fmt.Sscanf(parts[3], "m=%d,t=%d,p=%d", &memory, &iterations, &parallelism); err != nil {
		return false, fmt.Errorf("auth: parse argon2id parameters: %w", err)
	}
	if memory == 0 || memory > maxArgonMemory || iterations == 0 || iterations > maxArgonIters || parallelism == 0 {
		return false, errors.New("auth: argon2id parameters out of range")
	}

	salt, err := base64.RawStdEncoding.DecodeString(parts[4])
	if err != nil {
		return false, fmt.Errorf("auth: decode argon2id salt: %w", err)
	}
	if len(salt) == 0 {
		return false, errors.New("auth: argon2id salt must not be empty")
	}

	expected, err := base64.RawStdEncoding.DecodeString(parts[5])
	if err != nil {
		return false, fmt.Errorf("auth: decode argon2id digest: %w", err)
	}
	if len(expected) == 0 {
		return false, errors.New("auth: argon2id digest must not be empty")
	}

	computed := argon2.IDKey([]byte(password), salt, iterations, memory, parallelism, uint32(len(expected)))

	return subtle.ConstantTimeCompare(computed, expected) == 1, nil
}

func generateAPIKey() (plaintext, prefix, keyHash string, err error) {
	suffix, err := randomBase62(apiKeyRandomChars)
	if err != nil {
		return "", "", "", err
	}

	plaintext = APIKeyPrefixLive + suffix
	prefix = APIKeyPrefixLive + suffix[:apiKeyPrefixRandChars]
	keyHash = sha256Hex(plaintext)

	return plaintext, prefix, keyHash, nil
}

func randomBase62(length int) (string, error) {
	out := make([]byte, 0, length)
	buf := make([]byte, length*2)

	for len(out) < length {
		if _, err := rand.Read(buf); err != nil {
			return "", fmt.Errorf("read random bytes: %w", err)
		}

		for _, b := range buf {
			// Reject values >= 248 (62*4) to avoid modulo bias.
			if b >= 248 {
				continue
			}

			out = append(out, base62Alphabet[b%62])
			if len(out) == length {
				break
			}
		}
	}

	return string(out), nil
}

func generateDeviceUserCode() (string, error) {
	alphabetLen := len(deviceUserCodeAlphabet)
	limit := (256 / alphabetLen) * alphabetLen
	out := make([]byte, 0, deviceUserCodeLen)
	buf := make([]byte, deviceUserCodeLen*2)

	for len(out) < deviceUserCodeLen {
		if _, err := rand.Read(buf); err != nil {
			return "", fmt.Errorf("read random bytes: %w", err)
		}

		for _, b := range buf {
			if int(b) >= limit {
				continue
			}

			out = append(out, deviceUserCodeAlphabet[int(b)%alphabetLen])
			if len(out) == deviceUserCodeLen {
				break
			}
		}
	}

	return string(out[:4]) + "-" + string(out[4:]), nil
}

func normalizeDeviceUserCode(raw string) (string, error) {
	upper := strings.ToUpper(strings.TrimSpace(raw))
	var cleaned strings.Builder
	cleaned.Grow(deviceUserCodeLen)

	for i := range len(upper) {
		ch := upper[i]
		if ch == '-' || ch == ' ' {
			continue
		}
		if !strings.ContainsRune(deviceUserCodeAlphabet, rune(ch)) {
			return "", validationError("invalid user_code format")
		}
		cleaned.WriteByte(ch)
	}

	code := cleaned.String()
	if len(code) != deviceUserCodeLen {
		return "", validationError("invalid user_code format")
	}

	return code[:4] + "-" + code[4:], nil
}

func generateTokenAndHash() (raw, hash string, err error) {
	buf := make([]byte, randomTokenBytes)
	if _, err := rand.Read(buf); err != nil {
		return "", "", err
	}

	raw = base64.RawURLEncoding.EncodeToString(buf)
	hash = sha256Hex(raw)

	return raw, hash, nil
}

func sha256Hex(value string) string {
	sum := sha256.Sum256([]byte(value))

	return hex.EncodeToString(sum[:])
}

func generateUniqueSlug(name string) (string, error) {
	base := strings.ToLower(strings.TrimSpace(name))
	base = nonSlugCharsRegex.ReplaceAllString(base, "-")
	base = strings.Trim(base, "-")
	if base == "" {
		base = "org"
	}
	if len(base) > 54 {
		base = strings.TrimRight(base[:54], "-")
		if base == "" {
			base = "org"
		}
	}

	var suffix [4]byte
	if _, err := rand.Read(suffix[:]); err != nil {
		return "", fmt.Errorf("generate org slug suffix: %w", err)
	}

	return base + "-" + hex.EncodeToString(suffix[:]), nil
}

func normalizeAndValidateEmail(raw string) (string, error) {
	trimmed := strings.ToLower(strings.TrimSpace(raw))
	if trimmed == "" {
		return "", validationError("email is required")
	}

	addr, err := mail.ParseAddress(trimmed)
	if err != nil || addr.Address != trimmed {
		return "", validationError("invalid email address")
	}

	return trimmed, nil
}

func validatePassword(password string) error {
	if len(password) < minPasswordBytes {
		return validationError(fmt.Sprintf("password must be at least %d characters", minPasswordBytes))
	}
	if len(password) > maxPasswordBytes {
		return validationError(fmt.Sprintf("password must not exceed %d bytes", maxPasswordBytes))
	}

	return nil
}

func (s *AuthService) verifyDummyPassword(ctx context.Context, password string) {
	if s.dummyPasswordHash == "" {
		return
	}

	if _, err := s.passwordHasher.Verify(password, s.dummyPasswordHash); err != nil {
		slog.WarnContext(ctx, "dummy password verification failed",
			slog.Any("error", err),
		)
	}
}

func (s *AuthService) acquireOrgMemberLock(ctx context.Context, orgID pgtype.UUID) (func() error, error) {
	key := orgMemberAdvisoryLockKey(orgID)

	for attempt := range orgMemberLockMaxRetries {
		unlock, locked, err := s.repo.TryAdvisoryLock(ctx, key)
		if err != nil {
			return nil, fmt.Errorf("acquire org member advisory lock: %w", err)
		}
		if locked {
			return unlock, nil
		}

		if attempt == orgMemberLockMaxRetries-1 {
			break
		}

		timer := time.NewTimer(orgMemberLockRetryDelay)
		select {
		case <-ctx.Done():
			timer.Stop()

			return nil, ctx.Err()
		case <-timer.C:
		}
	}

	return nil, conflictError("another membership update is in progress for this organization; please retry")
}

func orgMemberAdvisoryLockKey(orgID pgtype.UUID) int64 {
	sum := sha256.Sum256(append([]byte("auth:org-member:"), orgID.Bytes[:]...))

	return int64(binary.BigEndian.Uint64(sum[:8]))
}

func defaultAuthorizeAPIKeyScopes(role string, scopes []string) error {
	normalizedRole := strings.ToUpper(strings.TrimSpace(role))

	switch normalizedRole {
	case RoleOwner, RoleAdmin:
		return nil
	case RoleDeveloper:
		for _, scope := range scopes {
			if strings.HasPrefix(scope, "billing:") || strings.HasPrefix(scope, "members:") {
				return forbiddenError(fmt.Sprintf("role %s cannot create api keys with scope %q", normalizedRole, scope))
			}

			switch scope {
			case ScopeProxyWrite, ScopeRunsRead, ScopeRunsRollback:
			default:
				if !strings.HasSuffix(scope, ":read") {
					return forbiddenError(fmt.Sprintf("role %s cannot create api keys with scope %q", normalizedRole, scope))
				}
			}
		}

		return nil
	case RoleAuditor:
		for _, scope := range scopes {
			if !strings.HasSuffix(scope, ":read") {
				return forbiddenError(fmt.Sprintf("role %s cannot create api keys with scope %q", normalizedRole, scope))
			}
		}

		return nil
	default:
		return forbiddenError(fmt.Sprintf("role %q is not authorized to create api keys", role))
	}
}

func normalizeAndValidateRole(raw string) (string, error) {
	role := strings.ToUpper(strings.TrimSpace(raw))
	switch role {
	case RoleOwner, RoleAdmin, RoleDeveloper, RoleAuditor:
		return role, nil
	default:
		return "", validationError(fmt.Sprintf("invalid role %q", raw))
	}
}

func normalizeAndValidateScopes(raw []string) ([]string, error) {
	if len(raw) == 0 {
		return nil, validationError("at least one scope is required")
	}

	seen := make(map[string]struct{}, len(raw))
	scopes := make([]string, 0, len(raw))
	for _, item := range raw {
		scope := strings.TrimSpace(item)
		if scope == "" || strings.ContainsAny(scope, " \t\r\n") {
			return nil, validationError(fmt.Sprintf("invalid scope %q", item))
		}
		if _, exists := seen[scope]; exists {
			continue
		}
		seen[scope] = struct{}{}
		scopes = append(scopes, scope)
	}

	return scopes, nil
}

func defaultOrgName(name, email string) string {
	if name != "" {
		return name + "'s Workspace"
	}

	local, _, found := strings.Cut(email, "@")
	if found && local != "" {
		return local + "'s Workspace"
	}

	return "Personal Workspace"
}

func formatExpiryDuration(d time.Duration) string {
	if d <= 0 {
		return ""
	}
	if d%(24*time.Hour) == 0 {
		days := d / (24 * time.Hour)
		if days == 1 {
			return "1 day"
		}
		return fmt.Sprintf("%d days", days)
	}
	if d%time.Hour == 0 {
		hours := d / time.Hour
		if hours == 1 {
			return "1 hour"
		}
		return fmt.Sprintf("%d hours", hours)
	}

	return d.Round(time.Minute).String()
}

func optionalNullString(raw string) null.String {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return null.String{}
	}

	return null.StringFrom(trimmed)
}

func unauthorizedError(msg string) error {
	return apperr.New(http.StatusUnauthorized, msg, apperr.ErrUnauthorized)
}

func forbiddenError(msg string) error {
	return apperr.New(http.StatusForbidden, msg, apperr.ErrUnauthorized)
}

func userFromRow(row authsqlc.User) User {
	return User{
		ID:              formatUUID(row.ID),
		Email:           row.Email,
		Name:            row.Name,
		EmailVerifiedAt: timestampToTimePtr(row.EmailVerifiedAt),
		CreatedAt:       timestampToTime(row.CreatedAt),
	}
}

func orgFromRow(row authsqlc.Organization) Organization {
	return Organization{
		ID:        formatUUID(row.ID),
		Name:      row.Name,
		Slug:      row.Slug,
		CreatedAt: timestampToTime(row.CreatedAt),
	}
}

func membershipFromRow(row authsqlc.Membership) Membership {
	return Membership{
		OrgID:     formatUUID(row.OrgID),
		UserID:    formatUUID(row.UserID),
		Role:      row.Role,
		CreatedAt: timestampToTime(row.CreatedAt),
	}
}

func invitationFromRow(row authsqlc.Invitation) Invitation {
	return Invitation{
		ID:         formatUUID(row.ID),
		OrgID:      formatUUID(row.OrgID),
		Email:      row.Email,
		Role:       row.Role,
		ExpiresAt:  timestampToTime(row.ExpiresAt),
		AcceptedAt: timestampToTimePtr(row.AcceptedAt),
		CreatedAt:  timestampToTime(row.CreatedAt),
	}
}

func apiKeyFromRow(row authsqlc.ApiKey) APIKey {
	return APIKey{
		ID:         formatUUID(row.ID),
		OrgID:      formatUUID(row.OrgID),
		CreatedBy:  formatUUID(row.CreatedBy),
		Name:       row.Name,
		KeyPrefix:  row.KeyPrefix,
		Scopes:     slices.Clone(row.Scopes),
		LastUsedAt: timestampToTimePtr(row.LastUsedAt),
		ExpiresAt:  timestampToTimePtr(row.ExpiresAt),
		RevokedAt:  timestampToTimePtr(row.RevokedAt),
		CreatedAt:  timestampToTime(row.CreatedAt),
	}
}
