package sqlstore

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"time"

	"github.com/zeroauthy/zeroauthy/internal/store"
)

// The SQL store implements store.FormsFlowsRepo (Plan 38b).

func (s *Store) FormsFlows() store.FormsFlowsRepo { return formsFlows{s} }

type formsFlows struct{ s *Store }

func nullTime(v sql.NullInt64) *time.Time {
	if !v.Valid {
		return nil
	}
	t := fromMicros(v.Int64)
	return &t
}

func (r formsFlows) one(ctx context.Context, q string, scan func(scanner) error, args ...any) error {
	err := scan(r.s.queryRow(ctx, q, args...))
	if errors.Is(err, sql.ErrNoRows) {
		return store.ErrNotFound
	}
	return err
}

func (r formsFlows) page(ctx context.Context, table, where, order string, p store.Page, cols string, each func(scanner) error, args ...any) (int, error) {
	var total int
	if err := r.s.queryRow(ctx, `SELECT COUNT(*) FROM `+table+` WHERE `+where, args...).Scan(&total); err != nil {
		return 0, err
	}
	rows, err := r.s.query(ctx, `SELECT `+cols+` FROM `+table+` WHERE `+where+` ORDER BY `+order+pageClause(p), args...)
	if err != nil {
		return 0, err
	}
	defer rows.Close()
	for rows.Next() {
		if err := each(rows); err != nil {
			return 0, err
		}
	}
	return total, rows.Err()
}

func (r formsFlows) changed(res sql.Result, err error) error {
	if err != nil {
		return r.s.conflict(err)
	}
	return expectRow(res)
}

// Forms.

const formCols = `tenant_id, id, name, body, created_at, updated_at, embedded_at, submitted_at`

func scanForm(row scanner) (*store.Form, error) {
	var f store.Form
	var body string
	var created, updated int64
	var embedded, submitted sql.NullInt64
	if err := row.Scan(&f.TenantID, &f.ID, &f.Name, &body, &created, &updated, &embedded, &submitted); err != nil {
		return nil, err
	}
	f.Body = json.RawMessage(body)
	f.CreatedAt, f.UpdatedAt = fromMicros(created), fromMicros(updated)
	f.EmbeddedAt, f.SubmittedAt = nullTime(embedded), nullTime(submitted)
	return &f, nil
}

func (r formsFlows) CreateForm(ctx context.Context, f *store.Form) error {
	_, err := r.s.write(ctx, nil, `INSERT INTO forms (`+formCols+`) VALUES (?,?,?,?,?,?,?,?)`,
		f.TenantID, f.ID, f.Name, string(f.Body), micros(f.CreatedAt), micros(f.UpdatedAt), nullMicros(f.EmbeddedAt), nullMicros(f.SubmittedAt))
	return r.s.conflict(err)
}

func (r formsFlows) GetForm(ctx context.Context, tid, id string) (out *store.Form, err error) {
	err = r.one(ctx, `SELECT `+formCols+` FROM forms WHERE tenant_id = ? AND id = ?`, func(s scanner) (e error) { out, e = scanForm(s); return }, tid, id)
	return out, err
}

func (r formsFlows) UpdateForm(ctx context.Context, f *store.Form) error {
	return r.changed(r.s.write(ctx, nil, `UPDATE forms SET name = ?, body = ?, updated_at = ?, embedded_at = ?, submitted_at = ? WHERE tenant_id = ? AND id = ?`,
		f.Name, string(f.Body), micros(f.UpdatedAt), nullMicros(f.EmbeddedAt), nullMicros(f.SubmittedAt), f.TenantID, f.ID))
}

func (r formsFlows) DeleteForm(ctx context.Context, tid, id string) error {
	return r.changed(r.s.write(ctx, nil, `DELETE FROM forms WHERE tenant_id = ? AND id = ?`, tid, id))
}

func (r formsFlows) ListForms(ctx context.Context, tid string, p store.Page) ([]*store.Form, int, error) {
	var out []*store.Form
	total, err := r.page(ctx, "forms", "tenant_id = ?", "created_at, id"+r.s.d.byteOrder, p, formCols, func(s scanner) error {
		f, err := scanForm(s)
		out = append(out, f)
		return err
	}, tid)
	return out, total, err
}

// Flows.

const flowCols = `tenant_id, id, name, actions, created_at, updated_at, executed_at`

func scanFlow(row scanner) (*store.Flow, error) {
	var f store.Flow
	var actions string
	var created, updated int64
	var executed sql.NullInt64
	if err := row.Scan(&f.TenantID, &f.ID, &f.Name, &actions, &created, &updated, &executed); err != nil {
		return nil, err
	}
	f.Actions = json.RawMessage(actions)
	f.CreatedAt, f.UpdatedAt, f.ExecutedAt = fromMicros(created), fromMicros(updated), nullTime(executed)
	return &f, nil
}

func (r formsFlows) CreateFlow(ctx context.Context, f *store.Flow) error {
	_, err := r.s.write(ctx, nil, `INSERT INTO flows (`+flowCols+`) VALUES (?,?,?,?,?,?,?)`,
		f.TenantID, f.ID, f.Name, string(f.Actions), micros(f.CreatedAt), micros(f.UpdatedAt), nullMicros(f.ExecutedAt))
	return r.s.conflict(err)
}

func (r formsFlows) GetFlow(ctx context.Context, tid, id string) (out *store.Flow, err error) {
	err = r.one(ctx, `SELECT `+flowCols+` FROM flows WHERE tenant_id = ? AND id = ?`, func(s scanner) (e error) { out, e = scanFlow(s); return }, tid, id)
	return out, err
}

func (r formsFlows) UpdateFlow(ctx context.Context, f *store.Flow) error {
	return r.changed(r.s.write(ctx, nil, `UPDATE flows SET name = ?, actions = ?, updated_at = ?, executed_at = ? WHERE tenant_id = ? AND id = ?`,
		f.Name, string(f.Actions), micros(f.UpdatedAt), nullMicros(f.ExecutedAt), f.TenantID, f.ID))
}

func (r formsFlows) MarkFlowExecuted(ctx context.Context, tid, id string, at time.Time) error {
	return r.changed(r.s.write(ctx, nil, `UPDATE flows SET executed_at = ? WHERE tenant_id = ? AND id = ?`, micros(at), tid, id))
}

func (r formsFlows) DeleteFlow(ctx context.Context, tid, id string) error {
	return r.s.atomic(ctx, nil, func(tx *Store) error {
		if _, err := tx.exec(ctx, `DELETE FROM flow_executions WHERE tenant_id = ? AND flow_id = ?`, tid, id); err != nil {
			return err
		}
		res, err := tx.exec(ctx, `DELETE FROM flows WHERE tenant_id = ? AND id = ?`, tid, id)
		if err != nil {
			return err
		}
		return expectRow(res)
	})
}

func (r formsFlows) ListFlows(ctx context.Context, tid string, p store.Page) ([]*store.Flow, int, error) {
	var out []*store.Flow
	total, err := r.page(ctx, "flows", "tenant_id = ?", "created_at, id"+r.s.d.byteOrder, p, flowCols, func(s scanner) error {
		f, err := scanFlow(s)
		out = append(out, f)
		return err
	}, tid)
	return out, total, err
}

// Vault connections.

const vaultCols = `tenant_id, id, app_id, name, environment, account_name, setup_sealed, fingerprint, ready, created_at, updated_at, refreshed_at`

func scanVault(row scanner) (*store.FlowVaultConnection, error) {
	var v store.FlowVaultConnection
	var created, updated int64
	var refreshed sql.NullInt64
	if err := row.Scan(&v.TenantID, &v.ID, &v.AppID, &v.Name, &v.Environment, &v.AccountName, &v.SetupSealed, &v.Fingerprint, &v.Ready, &created, &updated, &refreshed); err != nil {
		return nil, err
	}
	v.CreatedAt, v.UpdatedAt, v.RefreshedAt = fromMicros(created), fromMicros(updated), nullTime(refreshed)
	return &v, nil
}

func (r formsFlows) CreateFlowVaultConnection(ctx context.Context, v *store.FlowVaultConnection) error {
	_, err := r.s.write(ctx, nil, `INSERT INTO flow_vault_connections (`+vaultCols+`) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)`,
		v.TenantID, v.ID, v.AppID, v.Name, v.Environment, v.AccountName, nullBytes(v.SetupSealed), v.Fingerprint, v.Ready, micros(v.CreatedAt), micros(v.UpdatedAt), nullMicros(v.RefreshedAt))
	return r.s.conflict(err)
}

func (r formsFlows) GetFlowVaultConnection(ctx context.Context, tid, id string) (out *store.FlowVaultConnection, err error) {
	err = r.one(ctx, `SELECT `+vaultCols+` FROM flow_vault_connections WHERE tenant_id = ? AND id = ?`, func(s scanner) (e error) { out, e = scanVault(s); return }, tid, id)
	return out, err
}

func (r formsFlows) UpdateFlowVaultConnection(ctx context.Context, v *store.FlowVaultConnection) error {
	return r.changed(r.s.write(ctx, nil, `UPDATE flow_vault_connections SET app_id = ?, name = ?, environment = ?, account_name = ?, setup_sealed = ?, fingerprint = ?, ready = ?, updated_at = ?, refreshed_at = ? WHERE tenant_id = ? AND id = ?`,
		v.AppID, v.Name, v.Environment, v.AccountName, nullBytes(v.SetupSealed), v.Fingerprint, v.Ready, micros(v.UpdatedAt), nullMicros(v.RefreshedAt), v.TenantID, v.ID))
}

func (r formsFlows) DeleteFlowVaultConnection(ctx context.Context, tid, id string) error {
	return r.changed(r.s.write(ctx, nil, `DELETE FROM flow_vault_connections WHERE tenant_id = ? AND id = ?`, tid, id))
}

func (r formsFlows) ListFlowVaultConnections(ctx context.Context, tid string, p store.Page) ([]*store.FlowVaultConnection, int, error) {
	var out []*store.FlowVaultConnection
	total, err := r.page(ctx, "flow_vault_connections", "tenant_id = ?", "created_at, id"+r.s.d.byteOrder, p, vaultCols, func(s scanner) error {
		v, err := scanVault(s)
		out = append(out, v)
		return err
	}, tid)
	return out, total, err
}

// Executions.

const flowExecCols = `tenant_id, id, flow_id, trace_id, journey_id, status, debug, created_at, updated_at, started_at, ended_at`

func scanExecution(row scanner) (*store.FlowExecution, error) {
	var e store.FlowExecution
	var debug sql.NullString
	var created, updated int64
	var started, ended sql.NullInt64
	if err := row.Scan(&e.TenantID, &e.ID, &e.FlowID, &e.TraceID, &e.JourneyID, &e.Status, &debug, &created, &updated, &started, &ended); err != nil {
		return nil, err
	}
	if debug.Valid {
		e.Debug = json.RawMessage(debug.String)
	}
	e.CreatedAt, e.UpdatedAt, e.StartedAt, e.EndedAt = fromMicros(created), fromMicros(updated), nullTime(started), nullTime(ended)
	return &e, nil
}

func nullRawJSON(b json.RawMessage) any {
	if len(b) == 0 {
		return nil
	}
	return string(b)
}

func (r formsFlows) CreateFlowExecution(ctx context.Context, e *store.FlowExecution) error {
	_, err := r.s.write(ctx, nil, `INSERT INTO flow_executions (`+flowExecCols+`) VALUES (?,?,?,?,?,?,?,?,?,?,?)`,
		e.TenantID, e.ID, e.FlowID, e.TraceID, e.JourneyID, e.Status, nullRawJSON(e.Debug), micros(e.CreatedAt), micros(e.UpdatedAt), nullMicros(e.StartedAt), nullMicros(e.EndedAt))
	return r.s.conflict(err)
}

func (r formsFlows) UpdateFlowExecution(ctx context.Context, e *store.FlowExecution) error {
	return r.changed(r.s.write(ctx, nil, `UPDATE flow_executions SET trace_id = ?, journey_id = ?, status = ?, debug = ?, updated_at = ?, started_at = ?, ended_at = ? WHERE tenant_id = ? AND flow_id = ? AND id = ?`,
		e.TraceID, e.JourneyID, e.Status, nullRawJSON(e.Debug), micros(e.UpdatedAt), nullMicros(e.StartedAt), nullMicros(e.EndedAt), e.TenantID, e.FlowID, e.ID))
}

func (r formsFlows) GetFlowExecution(ctx context.Context, tid, flowID, id string) (out *store.FlowExecution, err error) {
	err = r.one(ctx, `SELECT `+flowExecCols+` FROM flow_executions WHERE tenant_id = ? AND flow_id = ? AND id = ?`, func(s scanner) (e error) { out, e = scanExecution(s); return }, tid, flowID, id)
	return out, err
}

func (r formsFlows) DeleteFlowExecution(ctx context.Context, tid, flowID, id string) error {
	return r.changed(r.s.write(ctx, nil, `DELETE FROM flow_executions WHERE tenant_id = ? AND flow_id = ? AND id = ?`, tid, flowID, id))
}

func (r formsFlows) ListFlowExecutions(ctx context.Context, tid, flowID string, p store.Page) ([]*store.FlowExecution, int, error) {
	var out []*store.FlowExecution
	total, err := r.page(ctx, "flow_executions", "tenant_id = ? AND flow_id = ?", "created_at DESC, id"+r.s.d.byteOrder+" DESC", p, flowExecCols, func(s scanner) error {
		e, err := scanExecution(s)
		out = append(out, e)
		return err
	}, tid, flowID)
	return out, total, err
}

func (r formsFlows) DeleteExpiredFlowExecutions(ctx context.Context, before time.Time) (int, error) {
	res, err := r.s.write(ctx, nil, `DELETE FROM flow_executions WHERE created_at < ?`, micros(before))
	if err != nil {
		return 0, err
	}
	n, err := res.RowsAffected()
	return int(n), err
}
