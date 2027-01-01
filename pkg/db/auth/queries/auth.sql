-- name: CreateUser :one
INSERT INTO users (id, email, password_hash, name, email_verified_at)
VALUES ($1, $2, $3, $4, $5)
RETURNING id, email, password_hash, name, email_verified_at, created_at;

-- name: GetUserByID :one
SELECT id, email, password_hash, name, email_verified_at, created_at
FROM users
WHERE id = $1;

-- name: GetUserByEmail :one
SELECT id, email, password_hash, name, email_verified_at, created_at
FROM users
WHERE email = $1;

-- name: CountUsers :one
SELECT COUNT(*)
FROM users;

-- name: MarkUserEmailVerified :one
UPDATE users
SET email_verified_at = COALESCE(email_verified_at, NOW())
WHERE id = $1
RETURNING id, email, password_hash, name, email_verified_at, created_at;

-- name: CreateEmailVerificationToken :one
INSERT INTO email_verification_tokens (id, user_id, token_hash, expires_at)
VALUES ($1, $2, $3, $4)
RETURNING id, user_id, token_hash, expires_at, used_at, created_at;

-- name: GetEmailVerificationTokenByHashForUpdate :one
SELECT id, user_id, token_hash, expires_at, used_at, created_at
FROM email_verification_tokens
WHERE token_hash = $1
FOR UPDATE;

-- name: MarkEmailVerificationTokenUsed :execrows
UPDATE email_verification_tokens
SET used_at = NOW()
WHERE id = $1 AND used_at IS NULL AND expires_at > NOW();

-- name: DeleteExpiredEmailVerificationTokens :execrows
DELETE FROM email_verification_tokens
WHERE expires_at < NOW() OR used_at IS NOT NULL;

-- name: CreateOrganization :one
INSERT INTO organizations (id, name, slug)
VALUES ($1, $2, $3)
RETURNING id, name, slug, created_at;

-- name: GetOrganizationByID :one
SELECT id, name, slug, created_at
FROM organizations
WHERE id = $1;

-- name: LockOrganization :one
SELECT id
FROM organizations
WHERE id = $1
FOR UPDATE;

-- name: ListOrganizationsForUser :many
SELECT
    o.id,
    o.name,
    o.slug,
    o.created_at,
    m.role,
    m.created_at AS joined_at
FROM organizations o
JOIN memberships m ON m.org_id = o.id
WHERE m.user_id = $1
ORDER BY o.created_at ASC, o.id ASC;

-- name: CreateMembership :one
INSERT INTO memberships (org_id, user_id, role)
VALUES ($1, $2, $3)
RETURNING org_id, user_id, role, created_at;

-- name: GetMembership :one
SELECT org_id, user_id, role, created_at
FROM memberships
WHERE org_id = $1 AND user_id = $2;

-- name: ListMembershipsByOrg :many
SELECT
    m.org_id,
    m.user_id,
    m.role,
    m.created_at,
    u.email,
    u.name
FROM memberships m
JOIN users u ON u.id = m.user_id
WHERE m.org_id = $1
ORDER BY m.created_at ASC, m.user_id ASC;

-- name: CountOrgOwners :one
SELECT COUNT(*)
FROM memberships
WHERE org_id = $1 AND role = 'OWNER';

-- name: CountMembersByOrg :one
SELECT COUNT(*)
FROM memberships
WHERE org_id = $1;

-- name: UpdateMembershipRole :one
UPDATE memberships
SET role = $3
WHERE org_id = $1 AND user_id = $2
RETURNING org_id, user_id, role, created_at;

-- name: DeleteMembership :execrows
DELETE FROM memberships
WHERE org_id = $1 AND user_id = $2;

-- name: CreateInvitation :one
INSERT INTO invitations (id, org_id, email, role, token_hash, expires_at)
VALUES ($1, $2, $3, $4, $5, $6)
RETURNING id, org_id, email, role, token_hash, expires_at, accepted_at, created_at;

-- name: GetInvitationByTokenHashForUpdate :one
SELECT id, org_id, email, role, token_hash, expires_at, accepted_at, created_at
FROM invitations
WHERE token_hash = $1
FOR UPDATE;

-- name: MarkInvitationAccepted :execrows
UPDATE invitations
SET accepted_at = NOW()
WHERE id = $1 AND accepted_at IS NULL AND expires_at > NOW();

-- name: DeleteExpiredOrAcceptedInvitations :execrows
DELETE FROM invitations
WHERE expires_at < NOW() OR accepted_at IS NOT NULL;

-- name: CreateSession :one
INSERT INTO sessions (id, user_id, refresh_token_hash, expires_at, user_agent, ip_address)
VALUES ($1, $2, $3, $4, $5, $6)
RETURNING id, user_id, refresh_token_hash, expires_at, revoked_at, user_agent, ip_address, created_at;

-- name: GetSessionByID :one
SELECT id, user_id, refresh_token_hash, expires_at, revoked_at, user_agent, ip_address, created_at
FROM sessions
WHERE id = $1;

-- name: GetSessionByRefreshTokenHashForUpdate :one
SELECT id, user_id, refresh_token_hash, expires_at, revoked_at, user_agent, ip_address, created_at
FROM sessions
WHERE refresh_token_hash = $1
FOR UPDATE;

-- name: RotateSessionRefreshToken :one
UPDATE sessions
SET refresh_token_hash = $2,
    expires_at = $3
WHERE id = $1
  AND revoked_at IS NULL
  AND expires_at > NOW()
  AND refresh_token_hash = $4
RETURNING id, user_id, refresh_token_hash, expires_at, revoked_at, user_agent, ip_address, created_at;

-- name: RevokeSession :execrows
UPDATE sessions
SET revoked_at = NOW()
WHERE id = $1 AND revoked_at IS NULL;

-- name: RevokeSessionByRefreshTokenHash :execrows
UPDATE sessions
SET revoked_at = NOW()
WHERE refresh_token_hash = $1 AND user_id = $2 AND revoked_at IS NULL;

-- name: DeleteExpiredSessions :execrows
DELETE FROM sessions
WHERE expires_at < NOW() OR revoked_at IS NOT NULL;

-- name: GetOAuthAccount :one
SELECT provider, provider_user_id, user_id, metadata, created_at
FROM oauth_accounts
WHERE provider = $1 AND provider_user_id = $2;

-- name: CreateOAuthAccount :one
INSERT INTO oauth_accounts (provider, provider_user_id, user_id, metadata)
VALUES ($1, $2, $3, $4)
RETURNING provider, provider_user_id, user_id, metadata, created_at;

-- name: CreateAPIKey :one
INSERT INTO api_keys (id, org_id, created_by, name, key_prefix, key_hash, scopes, expires_at)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
RETURNING id, org_id, created_by, name, key_prefix, key_hash, scopes, last_used_at, expires_at, revoked_at, created_at;

-- name: GetAPIKeyByHash :one
SELECT id, org_id, created_by, name, key_prefix, key_hash, scopes, last_used_at, expires_at, revoked_at, created_at
FROM api_keys
WHERE key_hash = $1;

-- name: GetAPIKeyByIDAndOrg :one
SELECT id, org_id, created_by, name, key_prefix, key_hash, scopes, last_used_at, expires_at, revoked_at, created_at
FROM api_keys
WHERE id = $1 AND org_id = $2;

-- name: ListAPIKeysByOrg :many
SELECT id, org_id, created_by, name, key_prefix, key_hash, scopes, last_used_at, expires_at, revoked_at, created_at
FROM api_keys
WHERE org_id = $1
ORDER BY created_at DESC, id DESC;

-- name: TouchAPIKeyLastUsed :exec
UPDATE api_keys
SET last_used_at = NOW()
WHERE id = $1;

-- name: RevokeAPIKey :one
UPDATE api_keys
SET revoked_at = NOW()
WHERE id = $1 AND org_id = $2 AND revoked_at IS NULL
RETURNING id, org_id, created_by, name, key_prefix, key_hash, scopes, last_used_at, expires_at, revoked_at, created_at;

-- name: CreateDeviceAuthCode :one
INSERT INTO device_auth_codes (id, device_code_hash, user_code, client_name, status, expires_at)
VALUES ($1, $2, $3, $4, 'PENDING', $5)
RETURNING id, device_code_hash, user_code, client_name, status, org_id, approved_by, api_key_id, encrypted_api_key, expires_at, consumed_at, created_at;

-- name: GetDeviceAuthCodeByUserCodeForUpdate :one
SELECT id, device_code_hash, user_code, client_name, status, org_id, approved_by, api_key_id, encrypted_api_key, expires_at, consumed_at, created_at
FROM device_auth_codes
WHERE user_code = $1
FOR UPDATE;

-- name: ApproveDeviceAuthCode :one
UPDATE device_auth_codes
SET status = 'APPROVED',
    org_id = $2,
    approved_by = $3,
    api_key_id = $4,
    encrypted_api_key = $5
WHERE id = $1
  AND status = 'PENDING'
  AND expires_at > NOW()
RETURNING id, device_code_hash, user_code, client_name, status, org_id, approved_by, api_key_id, encrypted_api_key, expires_at, consumed_at, created_at;

-- name: DenyDeviceAuthCode :one
UPDATE device_auth_codes
SET status = 'DENIED',
    org_id = $2,
    approved_by = $3,
    encrypted_api_key = NULL
WHERE id = $1
  AND status = 'PENDING'
  AND expires_at > NOW()
RETURNING id, device_code_hash, user_code, client_name, status, org_id, approved_by, api_key_id, encrypted_api_key, expires_at, consumed_at, created_at;

-- name: GetDeviceAuthCodeByHashForUpdate :one
SELECT id, device_code_hash, user_code, client_name, status, org_id, approved_by, api_key_id, encrypted_api_key, expires_at, consumed_at, created_at
FROM device_auth_codes
WHERE device_code_hash = $1
FOR UPDATE;

-- name: ConsumeDeviceAuthCode :execrows
UPDATE device_auth_codes
SET status = 'CONSUMED',
    encrypted_api_key = NULL,
    consumed_at = NOW()
WHERE id = $1
  AND status = 'APPROVED'
  AND expires_at > NOW()
  AND encrypted_api_key IS NOT NULL;

-- name: ExpireDeviceAuthCode :execrows
UPDATE device_auth_codes
SET status = 'EXPIRED',
    encrypted_api_key = NULL
WHERE id = $1
  AND status IN ('PENDING', 'APPROVED')
  AND expires_at <= NOW();

-- name: DeleteExpiredDeviceAuthCodes :execrows
DELETE FROM device_auth_codes
WHERE expires_at < NOW();
