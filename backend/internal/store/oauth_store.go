package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/google/uuid"
)

func (s *SQLStore) migrateOAuth(ctx context.Context) error {
	if s.driver == "sqlite" {
		// Columna client_id en api_tokens para bases SQLite existentes (se ignora si ya existe).
		_, _ = s.db.ExecContext(ctx, `ALTER TABLE api_tokens ADD COLUMN client_id TEXT NOT NULL DEFAULT '';`)

		stmts := []string{
			`CREATE TABLE IF NOT EXISTS oauth_identities (
				provider TEXT NOT NULL,
				provider_user_id TEXT NOT NULL,
				user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
				email TEXT NOT NULL DEFAULT '',
				created_at TEXT NOT NULL,
				PRIMARY KEY (provider, provider_user_id)
			);`,
			`CREATE INDEX IF NOT EXISTS oauth_identities_user_idx ON oauth_identities(user_id);`,
			`CREATE TABLE IF NOT EXISTS oauth_clients (
				client_id TEXT PRIMARY KEY,
				client_secret_hash TEXT NOT NULL DEFAULT '',
				client_name TEXT NOT NULL,
				client_uri TEXT NOT NULL DEFAULT '',
				redirect_uris TEXT NOT NULL,
				grant_types TEXT NOT NULL,
				token_endpoint_auth_method TEXT NOT NULL DEFAULT 'none',
				created_at TEXT NOT NULL
			);`,
			`CREATE TABLE IF NOT EXISTS oauth_auth_codes (
				code_hash TEXT PRIMARY KEY,
				client_id TEXT NOT NULL REFERENCES oauth_clients(client_id) ON DELETE CASCADE,
				user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
				redirect_uri TEXT NOT NULL,
				scopes TEXT NOT NULL,
				code_challenge TEXT NOT NULL,
				code_challenge_method TEXT NOT NULL DEFAULT 'S256',
				resource TEXT NOT NULL DEFAULT '',
				expires_at TEXT NOT NULL,
				used_at TEXT,
				created_at TEXT NOT NULL
			);`,
			`CREATE TABLE IF NOT EXISTS oauth_refresh_tokens (
				id TEXT PRIMARY KEY,
				token_hash TEXT NOT NULL UNIQUE,
				client_id TEXT NOT NULL REFERENCES oauth_clients(client_id) ON DELETE CASCADE,
				user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
				access_token_id TEXT NOT NULL DEFAULT '',
				scopes TEXT NOT NULL,
				resource TEXT NOT NULL DEFAULT '',
				created_at TEXT NOT NULL,
				expires_at TEXT NOT NULL,
				revoked_at TEXT
			);`,
			`CREATE INDEX IF NOT EXISTS oauth_refresh_user_idx ON oauth_refresh_tokens(user_id);`,
			`CREATE INDEX IF NOT EXISTS oauth_refresh_access_idx ON oauth_refresh_tokens(access_token_id);`,
		}
		for _, stmt := range stmts {
			if _, err := s.db.ExecContext(ctx, stmt); err != nil {
				return err
			}
		}
		return nil
	}

	stmts := []string{
		`ALTER TABLE api_tokens ADD COLUMN IF NOT EXISTS client_id TEXT NOT NULL DEFAULT '';`,
		`CREATE TABLE IF NOT EXISTS oauth_identities (
			provider VARCHAR(32) NOT NULL,
			provider_user_id VARCHAR(180) NOT NULL,
			user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
			email VARCHAR(320) NOT NULL DEFAULT '',
			created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
			PRIMARY KEY (provider, provider_user_id)
		);`,
		`CREATE INDEX IF NOT EXISTS oauth_identities_user_idx ON oauth_identities(user_id);`,
		`CREATE TABLE IF NOT EXISTS oauth_clients (
			client_id TEXT PRIMARY KEY,
			client_secret_hash VARCHAR(128) NOT NULL DEFAULT '',
			client_name VARCHAR(120) NOT NULL,
			client_uri TEXT NOT NULL DEFAULT '',
			redirect_uris TEXT NOT NULL,
			grant_types TEXT NOT NULL,
			token_endpoint_auth_method VARCHAR(40) NOT NULL DEFAULT 'none',
			created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
		);`,
		`CREATE TABLE IF NOT EXISTS oauth_auth_codes (
			code_hash CHAR(64) PRIMARY KEY,
			client_id TEXT NOT NULL REFERENCES oauth_clients(client_id) ON DELETE CASCADE,
			user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
			redirect_uri TEXT NOT NULL,
			scopes TEXT[] NOT NULL DEFAULT ARRAY['projects:read', 'projects:write']::TEXT[],
			code_challenge VARCHAR(160) NOT NULL,
			code_challenge_method VARCHAR(16) NOT NULL DEFAULT 'S256',
			resource TEXT NOT NULL DEFAULT '',
			expires_at TIMESTAMPTZ NOT NULL,
			used_at TIMESTAMPTZ,
			created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
		);`,
		`CREATE TABLE IF NOT EXISTS oauth_refresh_tokens (
			id UUID PRIMARY KEY,
			token_hash CHAR(64) NOT NULL UNIQUE,
			client_id TEXT NOT NULL REFERENCES oauth_clients(client_id) ON DELETE CASCADE,
			user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
			access_token_id VARCHAR(64) NOT NULL DEFAULT '',
			scopes TEXT[] NOT NULL DEFAULT ARRAY['projects:read', 'projects:write']::TEXT[],
			resource TEXT NOT NULL DEFAULT '',
			created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
			expires_at TIMESTAMPTZ NOT NULL,
			revoked_at TIMESTAMPTZ
		);`,
		// Amplía client_id a TEXT en despliegues PostgreSQL previos para soportar Client ID Metadata Documents (URLs HTTPS).
		`ALTER TABLE api_tokens ALTER COLUMN client_id TYPE TEXT;`,
		`ALTER TABLE oauth_clients ALTER COLUMN client_id TYPE TEXT;`,
		`ALTER TABLE oauth_auth_codes ALTER COLUMN client_id TYPE TEXT;`,
		`ALTER TABLE oauth_refresh_tokens ALTER COLUMN client_id TYPE TEXT;`,
		`CREATE INDEX IF NOT EXISTS oauth_refresh_user_idx ON oauth_refresh_tokens(user_id);`,
		`CREATE INDEX IF NOT EXISTS oauth_refresh_access_idx ON oauth_refresh_tokens(access_token_id);`,
	}
	for _, stmt := range stmts {
		if _, err := s.db.ExecContext(ctx, stmt); err != nil {
			return err
		}
	}
	return nil
}

// UpsertOAuthUser vincula o crea una cuenta de usuario a partir de una identidad OAuth verificada (Google, GitHub, OIDC).
func (s *SQLStore) UpsertOAuthUser(ctx context.Context, provider, providerUserID, email, name, fallbackPasswordHash string) (User, bool, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return User{}, false, err
	}
	defer func() { _ = tx.Rollback() }()

	// 1. Buscar identidad OAuth ya vinculada
	var linkedUserID string
	err = tx.QueryRowContext(
		ctx,
		s.rebind(`SELECT user_id FROM oauth_identities WHERE provider = ? AND provider_user_id = ?`),
		provider, providerUserID,
	).Scan(&linkedUserID)

	if err == nil && linkedUserID != "" {
		u, err := s.scanUserRow(tx.QueryRowContext(
			ctx,
			s.rebind(`SELECT id, name, email, company, password_hash, role, active, created_at, updated_at FROM users WHERE id = ?`),
			linkedUserID,
		))
		if err != nil {
			return User{}, false, err
		}
		if !u.Active {
			return User{}, false, ErrUserSuspended
		}
		if err := tx.Commit(); err != nil {
			return User{}, false, err
		}
		return u, false, nil
	}
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return User{}, false, err
	}

	// 2. Buscar cuenta existente por correo verificado para vincularla automáticamente
	now := time.Now().UTC()
	existing, err := s.scanUserRow(tx.QueryRowContext(
		ctx,
		s.rebind(`SELECT id, name, email, company, password_hash, role, active, created_at, updated_at FROM users WHERE email = ?`),
		email,
	))
	if err == nil {
		if !existing.Active {
			return User{}, false, ErrUserSuspended
		}
		if _, err := tx.ExecContext(
			ctx,
			s.rebind(`INSERT INTO oauth_identities (provider, provider_user_id, user_id, email, created_at) VALUES (?, ?, ?, ?, ?)`),
			provider, providerUserID, existing.ID, email, s.timeArg(now),
		); err != nil && !isUniqueViolation(err) {
			return User{}, false, err
		}
		if err := tx.Commit(); err != nil {
			return User{}, false, err
		}
		return existing, false, nil
	}
	if !errors.Is(err, ErrNotFound) {
		return User{}, false, err
	}

	// 3. Crear nueva cuenta (el primer usuario de la instancia recibe rol admin)
	var count int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(1) FROM users`).Scan(&count); err != nil {
		return User{}, false, err
	}
	role := "member"
	if count == 0 {
		role = "admin"
	}

	cleanName := strings.TrimSpace(name)
	if cleanName == "" {
		cleanName = strings.Split(email, "@")[0]
	}
	if len([]rune(cleanName)) > 80 {
		cleanName = string([]rune(cleanName)[:80])
	}

	userID := uuid.NewString()
	if _, err := tx.ExecContext(
		ctx,
		s.rebind(`INSERT INTO users (id, name, email, company, password_hash, role, active, created_at, updated_at) VALUES (?, ?, ?, '', ?, ?, ?, ?, ?)`),
		userID, cleanName, email, fallbackPasswordHash, role, s.boolArg(true), s.timeArg(now), s.timeArg(now),
	); err != nil {
		return User{}, false, err
	}

	if _, err := tx.ExecContext(
		ctx,
		s.rebind(`INSERT INTO oauth_identities (provider, provider_user_id, user_id, email, created_at) VALUES (?, ?, ?, ?, ?)`),
		provider, providerUserID, userID, email, s.timeArg(now),
	); err != nil {
		return User{}, false, err
	}

	if err := tx.Commit(); err != nil {
		return User{}, false, err
	}
	return User{
		ID:        userID,
		Name:      cleanName,
		Email:     email,
		Role:      role,
		Active:    true,
		CreatedAt: now,
		UpdatedAt: now,
	}, true, nil
}

// ---------------------------------------------------------------------------
// Clientes OAuth 2.1 (RFC 7591 Dynamic Client Registration + CIMD)
// ---------------------------------------------------------------------------

func normalizeOAuthClientDefaults(c *storeClientAlias) {
	if c.ClientID == "" {
		c.ClientID = "mcp_" + strings.ReplaceAll(uuid.NewString(), "-", "")
	}
	if strings.TrimSpace(c.ClientName) == "" {
		c.ClientName = "Cliente MCP"
	}
	if len(c.GrantTypes) == 0 {
		c.GrantTypes = []string{"authorization_code", "refresh_token"}
	}
	if c.TokenEndpointAuthMethod == "" {
		c.TokenEndpointAuthMethod = "none"
	}
}

type storeClientAlias = OAuthClient

func (s *SQLStore) CreateOAuthClient(ctx context.Context, c OAuthClient) (OAuthClient, error) {
	now := time.Now().UTC()
	normalizeOAuthClientDefaults(&c)
	c.CreatedAt = now

	urisJSON, _ := json.Marshal(c.RedirectURIs)
	grantsJSON, _ := json.Marshal(c.GrantTypes)

	_, err := s.db.ExecContext(
		ctx,
		s.rebind(`INSERT INTO oauth_clients (client_id, client_secret_hash, client_name, client_uri, redirect_uris, grant_types, token_endpoint_auth_method, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`),
		c.ClientID, c.ClientSecretHash, c.ClientName, c.ClientURI, string(urisJSON), string(grantsJSON), c.TokenEndpointAuthMethod, s.timeArg(now),
	)
	if err != nil {
		return OAuthClient{}, err
	}
	return c, nil
}

func (s *SQLStore) UpsertOAuthClient(ctx context.Context, c OAuthClient) (OAuthClient, error) {
	now := time.Now().UTC()
	normalizeOAuthClientDefaults(&c)
	c.CreatedAt = now

	urisJSON, _ := json.Marshal(c.RedirectURIs)
	grantsJSON, _ := json.Marshal(c.GrantTypes)

	_, err := s.db.ExecContext(
		ctx,
		s.rebind(`
			INSERT INTO oauth_clients (client_id, client_secret_hash, client_name, client_uri, redirect_uris, grant_types, token_endpoint_auth_method, created_at)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?)
			ON CONFLICT (client_id) DO UPDATE SET
				client_name = EXCLUDED.client_name,
				client_uri = EXCLUDED.client_uri,
				redirect_uris = EXCLUDED.redirect_uris,
				grant_types = EXCLUDED.grant_types,
				token_endpoint_auth_method = EXCLUDED.token_endpoint_auth_method,
				created_at = EXCLUDED.created_at
		`),
		c.ClientID, c.ClientSecretHash, c.ClientName, c.ClientURI, string(urisJSON), string(grantsJSON), c.TokenEndpointAuthMethod, s.timeArg(now),
	)
	if err != nil {
		return OAuthClient{}, err
	}
	return c, nil
}

func (s *SQLStore) GetOAuthClient(ctx context.Context, clientID string) (OAuthClient, error) {
	var c OAuthClient
	var urisStr, grantsStr string
	var createdRaw any
	err := s.db.QueryRowContext(
		ctx,
		s.rebind(`SELECT client_id, client_secret_hash, client_name, client_uri, redirect_uris, grant_types, token_endpoint_auth_method, created_at FROM oauth_clients WHERE client_id = ?`),
		clientID,
	).Scan(&c.ClientID, &c.ClientSecretHash, &c.ClientName, &c.ClientURI, &urisStr, &grantsStr, &c.TokenEndpointAuthMethod, &createdRaw)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return OAuthClient{}, ErrNotFound
		}
		return OAuthClient{}, err
	}
	_ = json.Unmarshal([]byte(urisStr), &c.RedirectURIs)
	_ = json.Unmarshal([]byte(grantsStr), &c.GrantTypes)
	c.CreatedAt = parseTime(createdRaw)
	return c, nil
}

// ---------------------------------------------------------------------------
// Códigos de Autorización PKCE S256 y Refresh Tokens Rotativos
// ---------------------------------------------------------------------------

func (s *SQLStore) CreateOAuthAuthCode(ctx context.Context, code OAuthAuthCode) error {
	now := time.Now().UTC()
	_, err := s.db.ExecContext(
		ctx,
		s.rebind(`INSERT INTO oauth_auth_codes (code_hash, client_id, user_id, redirect_uri, scopes, code_challenge, code_challenge_method, resource, expires_at, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`),
		code.CodeHash, code.ClientID, code.UserID, code.RedirectURI, s.encodeScopes(code.Scopes), code.CodeChallenge, code.CodeChallengeMethod, code.Resource, s.timeArg(code.ExpiresAt), s.timeArg(now),
	)
	return err
}

func (s *SQLStore) ConsumeOAuthAuthCode(ctx context.Context, codeHash string) (OAuthAuthCode, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return OAuthAuthCode{}, err
	}
	defer func() { _ = tx.Rollback() }()

	query := `SELECT code_hash, client_id, user_id, redirect_uri, scopes, code_challenge, code_challenge_method, resource, expires_at, used_at, created_at FROM oauth_auth_codes WHERE code_hash = ?`
	if s.driver == "postgres" {
		query += ` FOR UPDATE`
	}

	var c OAuthAuthCode
	var scopesRaw, expiresRaw, usedRaw, createdRaw any
	err = tx.QueryRowContext(ctx, s.rebind(query), codeHash).Scan(
		&c.CodeHash, &c.ClientID, &c.UserID, &c.RedirectURI, &scopesRaw, &c.CodeChallenge, &c.CodeChallengeMethod, &c.Resource, &expiresRaw, &usedRaw, &createdRaw,
	)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return OAuthAuthCode{}, ErrNotFound
		}
		return OAuthAuthCode{}, err
	}

	now := time.Now().UTC()
	if parseOptTime(usedRaw) != nil {
		// OAuth 2.1: reutilizar un código consumido invalida el intercambio.
		return OAuthAuthCode{}, ErrNotFound
	}
	c.ExpiresAt = parseTime(expiresRaw)
	if now.After(c.ExpiresAt) {
		return OAuthAuthCode{}, ErrNotFound
	}
	c.Scopes = decodeScopes(scopesRaw)
	c.CreatedAt = parseTime(createdRaw)

	res, err := tx.ExecContext(
		ctx,
		s.rebind(`UPDATE oauth_auth_codes SET used_at = ? WHERE code_hash = ? AND used_at IS NULL`),
		s.timeArg(now), codeHash,
	)
	if err != nil {
		return OAuthAuthCode{}, err
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return OAuthAuthCode{}, ErrNotFound
	}
	if err := tx.Commit(); err != nil {
		return OAuthAuthCode{}, err
	}
	return c, nil
}

func (s *SQLStore) CreateOAuthTokenPair(ctx context.Context, in OAuthTokenPairInput) (APITokenInfo, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return APITokenInfo{}, err
	}
	defer func() { _ = tx.Rollback() }()

	now := time.Now().UTC()
	accessID := uuid.NewString()
	refreshID := uuid.NewString()
	scopes := in.Scopes
	if len(scopes) == 0 {
		scopes = append([]string(nil), DefaultTokenScopes...)
	}
	cleanName := strings.TrimSpace(in.TokenName)
	if len([]rune(cleanName)) > 80 {
		cleanName = string([]rune(cleanName)[:80])
	}

	if _, err := tx.ExecContext(
		ctx,
		s.rebind(`INSERT INTO api_tokens (id, user_id, name, token_prefix, token_hash, client_id, scopes, created_at, expires_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`),
		accessID, in.UserID, cleanName, in.AccessPrefix, in.AccessTokenHash, in.ClientID, s.encodeScopes(scopes), s.timeArg(now), s.timeArg(in.AccessExpiresAt),
	); err != nil {
		return APITokenInfo{}, err
	}

	if _, err := tx.ExecContext(
		ctx,
		s.rebind(`INSERT INTO oauth_refresh_tokens (id, token_hash, client_id, user_id, access_token_id, scopes, resource, created_at, expires_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`),
		refreshID, in.RefreshTokenHash, in.ClientID, in.UserID, accessID, s.encodeScopes(scopes), in.Resource, s.timeArg(now), s.timeArg(in.RefreshExpiresAt),
	); err != nil {
		return APITokenInfo{}, err
	}

	if err := tx.Commit(); err != nil {
		return APITokenInfo{}, err
	}
	exp := in.AccessExpiresAt.UTC()
	return APITokenInfo{
		ID:        accessID,
		Name:      cleanName,
		Prefix:    in.AccessPrefix,
		ClientID:  in.ClientID,
		Scopes:    scopes,
		CreatedAt: now,
		ExpiresAt: &exp,
	}, nil
}

func (s *SQLStore) RotateOAuthRefreshToken(ctx context.Context, oldRefreshHash string, next OAuthTokenPairInput) (OAuthRotatedPair, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return OAuthRotatedPair{}, err
	}
	defer func() { _ = tx.Rollback() }()

	query := `
		SELECT
			rt.id, rt.client_id, rt.access_token_id, rt.scopes, rt.resource, rt.expires_at, rt.revoked_at,
			u.id, u.name, u.email, u.company, u.role, u.active, u.created_at, u.updated_at
		FROM oauth_refresh_tokens rt
		JOIN users u ON u.id = rt.user_id
		WHERE rt.token_hash = ?
	`
	if s.driver == "postgres" {
		query += ` FOR UPDATE`
	}

	var rtID, clientID, prevAccessID, resource string
	var scopesRaw, expiresRaw, revokedRaw, activeRaw, uCreated, uUpdated any
	var company sql.NullString
	var u User

	err = tx.QueryRowContext(ctx, s.rebind(query), oldRefreshHash).Scan(
		&rtID, &clientID, &prevAccessID, &scopesRaw, &resource, &expiresRaw, &revokedRaw,
		&u.ID, &u.Name, &u.Email, &company, &u.Role, &activeRaw, &uCreated, &uUpdated,
	)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return OAuthRotatedPair{}, ErrNotFound
		}
		return OAuthRotatedPair{}, err
	}

	now := time.Now().UTC()
	if parseOptTime(revokedRaw) != nil || now.After(parseTime(expiresRaw)) {
		return OAuthRotatedPair{}, ErrNotFound
	}
	u.Company = company.String
	u.Active = parseBool(activeRaw)
	u.CreatedAt = parseTime(uCreated)
	u.UpdatedAt = parseTime(uUpdated)
	if !u.Active {
		return OAuthRotatedPair{}, ErrUserSuspended
	}

	if next.ClientID != "" && next.ClientID != clientID {
		return OAuthRotatedPair{}, ErrNotFound
	}

	grantedScopes := decodeScopes(scopesRaw)
	scopesToIssue := grantedScopes
	if len(next.Scopes) > 0 {
		// OAuth 2.1 permite reducir scopes en refresh, pero nunca ampliarlos.
		allowedSet := make(map[string]bool, len(grantedScopes))
		for _, g := range grantedScopes {
			allowedSet[g] = true
		}
		for _, reqSc := range next.Scopes {
			if !allowedSet[reqSc] {
				return OAuthRotatedPair{}, ErrConflict
			}
		}
		scopesToIssue = next.Scopes
	}

	// Revoca el refresh token anterior y su access token asociado.
	if _, err := tx.ExecContext(ctx, s.rebind(`UPDATE oauth_refresh_tokens SET revoked_at = ? WHERE id = ?`), s.timeArg(now), rtID); err != nil {
		return OAuthRotatedPair{}, err
	}
	if prevAccessID != "" {
		_, _ = tx.ExecContext(ctx, s.rebind(`UPDATE api_tokens SET revoked_at = ? WHERE id = ? AND revoked_at IS NULL`), s.timeArg(now), prevAccessID)
	}

	newAccessID := uuid.NewString()
	newRefreshID := uuid.NewString()
	cleanName := strings.TrimSpace(next.TokenName)
	if cleanName == "" {
		cleanName = "OAuth MCP"
	}
	if len([]rune(cleanName)) > 80 {
		cleanName = string([]rune(cleanName)[:80])
	}

	if _, err := tx.ExecContext(
		ctx,
		s.rebind(`INSERT INTO api_tokens (id, user_id, name, token_prefix, token_hash, client_id, scopes, created_at, expires_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`),
		newAccessID, u.ID, cleanName, next.AccessPrefix, next.AccessTokenHash, clientID, s.encodeScopes(scopesToIssue), s.timeArg(now), s.timeArg(next.AccessExpiresAt),
	); err != nil {
		return OAuthRotatedPair{}, err
	}

	if _, err := tx.ExecContext(
		ctx,
		s.rebind(`INSERT INTO oauth_refresh_tokens (id, token_hash, client_id, user_id, access_token_id, scopes, resource, created_at, expires_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`),
		newRefreshID, next.RefreshTokenHash, clientID, u.ID, newAccessID, s.encodeScopes(scopesToIssue), resource, s.timeArg(now), s.timeArg(next.RefreshExpiresAt),
	); err != nil {
		return OAuthRotatedPair{}, err
	}

	if err := tx.Commit(); err != nil {
		return OAuthRotatedPair{}, err
	}
	exp := next.AccessExpiresAt.UTC()
	return OAuthRotatedPair{
		User:     u,
		ClientID: clientID,
		Scopes:   scopesToIssue,
		Resource: resource,
		Token: APITokenInfo{
			ID:        newAccessID,
			Name:      cleanName,
			Prefix:    next.AccessPrefix,
			ClientID:  clientID,
			Scopes:    scopesToIssue,
			CreatedAt: now,
			ExpiresAt: &exp,
		},
	}, nil
}

func (s *SQLStore) RevokeOAuthTokenByHash(ctx context.Context, tokenHash string) error {
	now := time.Now().UTC()
	// 1. Si es un access_token en api_tokens, revocarlo y revocar su refresh_token vinculado.
	var accessID string
	if err := s.db.QueryRowContext(ctx, s.rebind(`SELECT id FROM api_tokens WHERE token_hash = ?`), tokenHash).Scan(&accessID); err == nil && accessID != "" {
		_, _ = s.db.ExecContext(ctx, s.rebind(`UPDATE api_tokens SET revoked_at = ? WHERE id = ? AND revoked_at IS NULL`), s.timeArg(now), accessID)
		_, _ = s.db.ExecContext(ctx, s.rebind(`UPDATE oauth_refresh_tokens SET revoked_at = ? WHERE access_token_id = ? AND revoked_at IS NULL`), s.timeArg(now), accessID)
		return nil
	}

	// 2. Si es un refresh_token, revocarlo y revocar su access_token asociado.
	var linkedAccessID string
	if err := s.db.QueryRowContext(ctx, s.rebind(`SELECT access_token_id FROM oauth_refresh_tokens WHERE token_hash = ?`), tokenHash).Scan(&linkedAccessID); err == nil {
		_, _ = s.db.ExecContext(ctx, s.rebind(`UPDATE oauth_refresh_tokens SET revoked_at = ? WHERE token_hash = ? AND revoked_at IS NULL`), s.timeArg(now), tokenHash)
		if linkedAccessID != "" {
			_, _ = s.db.ExecContext(ctx, s.rebind(`UPDATE api_tokens SET revoked_at = ? WHERE id = ? AND revoked_at IS NULL`), s.timeArg(now), linkedAccessID)
		}
	}
	return nil
}
