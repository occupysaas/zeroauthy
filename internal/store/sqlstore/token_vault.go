package sqlstore

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"strings"
	"time"

	"github.com/zeroauthy/zeroauthy/internal/store"
)

// The SQL store implements store.TokenVaultStore (Plan 43).

const connectedAccountCols = `tenant_id, id, user_id, connection_id, subject, email, scopes, sealed_tokens, version, status, created_at, updated_at`

func scanConnectedAccount(row scanner) (*store.ConnectedAccount, error) {
	var a store.ConnectedAccount
	var scopes, status string
	var created, updated int64
	if err := row.Scan(&a.TenantID, &a.ID, &a.UserID, &a.ConnectionID, &a.Subject, &a.Email, &scopes, &a.SealedTokens, &a.Version, &status, &created, &updated); err != nil {
		return nil, err
	}
	if err := fromJSON(scopes, &a.Scopes); err != nil {
		return nil, err
	}
	a.Status = store.ConnectedAccountStatus(status)
	a.CreatedAt, a.UpdatedAt = fromMicros(created), fromMicros(updated)
	return &a, nil
}

func (s *Store) connectedAccountWhere(ctx context.Context, lock, where string, args ...any) (*store.ConnectedAccount, error) {
	a, err := scanConnectedAccount(s.queryRow(ctx, `SELECT `+connectedAccountCols+` FROM connected_accounts WHERE `+where+lock, args...))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, store.ErrNotFound
	}
	return a, err
}

func (s *Store) connectedAccountList(ctx context.Context, where string, args ...any) ([]*store.ConnectedAccount, error) {
	rows, err := s.query(ctx, `SELECT `+connectedAccountCols+` FROM connected_accounts WHERE `+where+` ORDER BY created_at DESC, id DESC`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*store.ConnectedAccount
	for rows.Next() {
		a, err := scanConnectedAccount(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

func (s *Store) SaveConnectedAccount(ctx context.Context, a *store.ConnectedAccount) (*store.ConnectedAccount, error) {
	scopes, err := toJSON(a.Scopes)
	if err != nil {
		return nil, err
	}
	// The column holds the key's digest: subjects are unbounded (migration 0055).
	sum := sha256.Sum256([]byte(store.ConnectedAccountKey(a.Subject, a.UserID)))
	accountKey := hex.EncodeToString(sum[:])
	var out *store.ConnectedAccount
	err = s.atomicRetry(ctx, nil, func(tx *Store) error {
		cur, err := tx.connectedAccountWhere(ctx, tx.d.forUpdate, `tenant_id = ? AND connection_id = ? AND account_key = ?`, a.TenantID, a.ConnectionID, accountKey)
		switch {
		case errors.Is(err, store.ErrNotFound):
			next := a.Clone()
			next.Version = 1
			if _, err := tx.exec(ctx, `INSERT INTO connected_accounts (tenant_id, id, user_id, connection_id, account_key, subject, email, scopes, sealed_tokens, version, status, created_at, updated_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)`,
				a.TenantID, a.ID, a.UserID, a.ConnectionID, accountKey, a.Subject, a.Email, scopes, a.SealedTokens, next.Version, string(a.Status), micros(a.CreatedAt), micros(a.UpdatedAt)); err != nil {
				return tx.conflict(err)
			}
			out = next
			return nil
		case err != nil:
			return err
		}
		if cur.UserID != a.UserID {
			return store.ErrConflict
		}
		next := a.Clone()
		next.ID, next.CreatedAt, next.Version = cur.ID, cur.CreatedAt, cur.Version+1
		if _, err := tx.exec(ctx, `UPDATE connected_accounts SET subject = ?, email = ?, scopes = ?, sealed_tokens = ?, version = ?, status = ?, updated_at = ? WHERE tenant_id = ? AND id = ?`,
			next.Subject, next.Email, scopes, next.SealedTokens, next.Version, string(next.Status), micros(next.UpdatedAt), cur.TenantID, cur.ID); err != nil {
			return err
		}
		out = next
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

func (s *Store) GetConnectedAccount(ctx context.Context, tid, id string) (*store.ConnectedAccount, error) {
	return s.connectedAccountWhere(ctx, "", `tenant_id = ? AND id = ?`, tid, id)
}

func (s *Store) ListConnectedAccounts(ctx context.Context, tid string, f store.ConnectedAccountFilter) ([]*store.ConnectedAccount, error) {
	where := []string{`tenant_id = ?`, `user_id = ?`}
	args := []any{tid, f.UserID}
	if len(f.ConnectionIDs) > 0 {
		where = append(where, `connection_id IN (?`+strings.Repeat(",?", len(f.ConnectionIDs)-1)+`)`)
		for _, c := range f.ConnectionIDs {
			args = append(args, c)
		}
	}
	if f.After != nil {
		where = append(where, `(created_at < ? OR (created_at = ? AND id < ?))`)
		args = append(args, micros(f.After.CreatedAt), micros(f.After.CreatedAt), f.After.ID)
	}
	q := strings.Join(where, " AND ")
	if f.Limit > 0 {
		q += ` ORDER BY created_at DESC, id DESC LIMIT ?`
		args = append(args, f.Limit)
		rows, err := s.query(ctx, `SELECT `+connectedAccountCols+` FROM connected_accounts WHERE `+q, args...)
		if err != nil {
			return nil, err
		}
		defer rows.Close()
		var out []*store.ConnectedAccount
		for rows.Next() {
			a, err := scanConnectedAccount(rows)
			if err != nil {
				return nil, err
			}
			out = append(out, a)
		}
		return out, rows.Err()
	}
	return s.connectedAccountList(ctx, q, args...)
}

func (s *Store) ListConnectedAccountsByConnection(ctx context.Context, tid, connectionID string) ([]*store.ConnectedAccount, error) {
	return s.connectedAccountList(ctx, `tenant_id = ? AND connection_id = ?`, tid, connectionID)
}

func (s *Store) UpdateConnectedAccountTokens(ctx context.Context, tid, id string, version int64, sealed []byte, status store.ConnectedAccountStatus, at time.Time) (*store.ConnectedAccount, error) {
	var out *store.ConnectedAccount
	err := s.atomicRetry(ctx, nil, func(tx *Store) error {
		res, err := tx.exec(ctx, `UPDATE connected_accounts SET sealed_tokens = ?, status = ?, updated_at = ?, version = version + 1 WHERE tenant_id = ? AND id = ? AND version = ?`,
			sealed, string(status), micros(at), tid, id, version)
		if err != nil {
			return err
		}
		n, err := res.RowsAffected()
		if err != nil {
			return err
		}
		out, err = tx.GetConnectedAccount(ctx, tid, id)
		if err != nil {
			return err
		}
		if n != 1 {
			out = nil
			return store.ErrConflict
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

func (s *Store) DeleteConnectedAccount(ctx context.Context, tid, id string) (*store.ConnectedAccount, error) {
	var out *store.ConnectedAccount
	err := s.atomicRetry(ctx, nil, func(tx *Store) error {
		a, err := tx.connectedAccountWhere(ctx, tx.d.forUpdate, `tenant_id = ? AND id = ?`, tid, id)
		if err != nil {
			return err
		}
		if _, err := tx.exec(ctx, `DELETE FROM connected_accounts WHERE tenant_id = ? AND id = ?`, tid, id); err != nil {
			return err
		}
		out = a
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

const connectSessionCols = `tenant_id, session_hash, ticket_hash, state_hash, cookie_hash, code_hash, user_id, client_id, connection_id, revision, origin, redirect_uri, app_state, code_challenge, scopes, authorization_params, sealed_proof, sealed_result, status, expires_at, created_at`

func scanConnectSession(row scanner) (*store.ConnectSession, error) {
	var c store.ConnectSession
	var state, code sql.NullString
	var scopes, status string
	var expires, created int64
	if err := row.Scan(&c.TenantID, &c.SessionHash, &c.TicketHash, &state, &c.CookieHash, &code, &c.UserID, &c.ClientID, &c.ConnectionID, &c.Revision,
		&c.Origin, &c.RedirectURI, &c.AppState, &c.CodeChallenge, &scopes, &c.AuthorizationParams, &c.SealedProof, &c.SealedResult, &status, &expires, &created); err != nil {
		return nil, err
	}
	c.StateHash, c.CodeHash = state.String, code.String
	if err := fromJSON(scopes, &c.Scopes); err != nil {
		return nil, err
	}
	if len(c.AuthorizationParams) == 0 {
		c.AuthorizationParams = nil
	}
	if len(c.SealedProof) == 0 {
		c.SealedProof = nil
	}
	if len(c.SealedResult) == 0 {
		c.SealedResult = nil
	}
	c.Status = store.ConnectSessionStatus(status)
	c.ExpiresAt, c.CreatedAt = fromMicros(expires), fromMicros(created)
	return &c, nil
}

func (s *Store) CreateConnectSession(ctx context.Context, c *store.ConnectSession) error {
	scopes, err := toJSON(c.Scopes)
	if err != nil {
		return err
	}
	_, err = s.write(ctx, nil, `INSERT INTO connect_sessions (`+connectSessionCols+`) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		c.TenantID, c.SessionHash, c.TicketHash, nullString(c.StateHash), c.CookieHash, nullString(c.CodeHash), c.UserID, c.ClientID, c.ConnectionID, c.Revision,
		c.Origin, c.RedirectURI, c.AppState, c.CodeChallenge, scopes, nullBytes(c.AuthorizationParams), nullBytes(c.SealedProof), nullBytes(c.SealedResult),
		string(c.Status), micros(c.ExpiresAt), micros(c.CreatedAt))
	return s.conflict(err)
}

func (s *Store) connectSessionWhere(ctx context.Context, lock, col string, tid, v string) (*store.ConnectSession, error) {
	c, err := scanConnectSession(s.queryRow(ctx, `SELECT `+connectSessionCols+` FROM connect_sessions WHERE tenant_id = ? AND `+col+` = ?`+lock, tid, v))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, store.ErrNotFound
	}
	return c, err
}

func (s *Store) GetConnectSession(ctx context.Context, tid, sessionHash string) (*store.ConnectSession, error) {
	return s.connectSessionWhere(ctx, "", "session_hash", tid, sessionHash)
}

func (s *Store) GetConnectSessionBy(ctx context.Context, tid, field, hash string) (*store.ConnectSession, error) {
	col := map[string]string{"ticket": "ticket_hash", "state": "state_hash", "code": "code_hash"}[field]
	if col == "" || hash == "" {
		return nil, store.ErrNotFound
	}
	return s.connectSessionWhere(ctx, "", col, tid, hash)
}

func (s *Store) AdvanceConnectSession(ctx context.Context, from store.ConnectSessionStatus, c *store.ConnectSession) error {
	scopes, err := toJSON(c.Scopes)
	if err != nil {
		return err
	}
	return s.atomicRetry(ctx, nil, func(tx *Store) error {
		res, err := tx.exec(ctx, `UPDATE connect_sessions SET state_hash = ?, cookie_hash = ?, code_hash = ?, scopes = ?, authorization_params = ?, sealed_proof = ?, sealed_result = ?, status = ?, revision = ?, expires_at = ? WHERE tenant_id = ? AND session_hash = ? AND status = ?`,
			nullString(c.StateHash), c.CookieHash, nullString(c.CodeHash), scopes, nullBytes(c.AuthorizationParams), nullBytes(c.SealedProof), nullBytes(c.SealedResult),
			string(c.Status), c.Revision, micros(c.ExpiresAt), c.TenantID, c.SessionHash, string(from))
		if err != nil {
			return tx.conflict(err)
		}
		n, err := res.RowsAffected()
		if err != nil {
			return err
		}
		if n == 1 {
			return nil
		}
		if _, err := tx.GetConnectSession(ctx, c.TenantID, c.SessionHash); err != nil {
			return err
		}
		return store.ErrAlreadyUsed
	})
}

func (s *Store) DeleteExpiredConnectSessions(ctx context.Context, before time.Time) (int, error) {
	res, err := s.write(ctx, s.sweep(), `DELETE FROM connect_sessions WHERE expires_at <= ?`, micros(before))
	if err != nil {
		return 0, err
	}
	n, err := res.RowsAffected()
	return int(n), err
}
