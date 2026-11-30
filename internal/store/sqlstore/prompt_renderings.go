package sqlstore

import (
	"context"
	"database/sql"
	"errors"
	"github.com/zeroauthy/zeroauthy/internal/store"
)

type promptRenderings struct{ s *Store }

func (s *Store) PromptRenderings() store.PromptRenderings { return promptRenderings{s} }
func scanRendering(row scanner) (*store.PromptRendering, error) {
	var r store.PromptRendering
	var updated int64
	if err := row.Scan(&r.TenantID, &r.Prompt, &r.Screen, &r.Config, &updated); err != nil {
		return nil, err
	}
	r.UpdatedAt = fromMicros(updated)
	return &r, nil
}

const renderingCols = `tenant_id, prompt, screen, config, updated_at`

func (r promptRenderings) Get(ctx context.Context, tid, prompt, screen string) (*store.PromptRendering, error) {
	v, err := scanRendering(r.s.queryRow(ctx, `SELECT `+renderingCols+` FROM prompt_renderings WHERE tenant_id=? AND prompt=? AND screen=?`, tid, prompt, screen))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, store.ErrNotFound
	}
	return v, err
}
func (r promptRenderings) List(ctx context.Context, tid string, f store.RenderingFilter, page, perPage int) ([]*store.PromptRendering, int, error) {
	rows, err := r.s.query(ctx, `SELECT `+renderingCols+` FROM prompt_renderings WHERE tenant_id=? ORDER BY prompt, screen`, tid)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	all := []*store.PromptRendering{}
	for rows.Next() {
		v, e := scanRendering(rows)
		if e != nil {
			return nil, 0, e
		}
		all = append(all, v)
	}
	if err := rows.Err(); err != nil {
		return nil, 0, err
	}
	return store.PagePromptRenderings(all, f, page, perPage)
}
func (r promptRenderings) Put(ctx context.Context, v *store.PromptRendering) error {
	return r.PutMany(ctx, []*store.PromptRendering{v})
}
func (r promptRenderings) PutMany(ctx context.Context, rs []*store.PromptRendering) error {
	for _, v := range rs {
		if err := store.ValidatePromptRendering(v); err != nil {
			return err
		}
	}
	return r.s.atomicRetry(ctx, nil, func(tx *Store) error {
		for _, v := range rs {
			q := `INSERT INTO prompt_renderings (` + renderingCols + `) VALUES (?,?,?,?,?) ON CONFLICT (tenant_id,prompt,screen) DO UPDATE SET config=excluded.config, updated_at=excluded.updated_at`
			if tx.d.name == "mysql" {
				q = `INSERT INTO prompt_renderings (` + renderingCols + `) VALUES (?,?,?,?,?) ON DUPLICATE KEY UPDATE config=VALUES(config), updated_at=VALUES(updated_at)`
			}
			if _, err := tx.exec(ctx, q, v.TenantID, v.Prompt, v.Screen, []byte(v.Config), micros(v.UpdatedAt)); err != nil {
				return err
			}
		}
		return nil
	})
}
