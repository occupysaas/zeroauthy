package sqlstore

import (
	"context"
	"database/sql"
	"errors"

	"github.com/zeroauthy/zeroauthy/internal/store"
)

const deviceCredentialCols = `tenant_id,id,user_id,client_id,device_id,device_name,value`

func scanDeviceCredential(r scanner) (*store.DeviceCredential, error) {
	a := new(store.DeviceCredential)
	err := r.Scan(&a.TenantID, &a.ID, &a.UserID, &a.ClientID, &a.DeviceID, &a.DeviceName, &a.Value)
	return a, err
}
func (s *Store) CreateDeviceCredential(ctx context.Context, a *store.DeviceCredential) error {
	_, err := s.exec(ctx, `INSERT INTO device_credentials (`+deviceCredentialCols+`) VALUES (?,?,?,?,?,?,?)`, a.TenantID, a.ID, a.UserID, a.ClientID, a.DeviceID, a.DeviceName, a.Value)
	return s.conflict(err)
}
func (s *Store) GetDeviceCredential(ctx context.Context, tid, id string) (*store.DeviceCredential, error) {
	a, err := scanDeviceCredential(s.queryRow(ctx, `SELECT `+deviceCredentialCols+` FROM device_credentials WHERE tenant_id=? AND id=?`, tid, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, store.ErrNotFound
	}
	return a, err
}
func (s *Store) ListDeviceCredentials(ctx context.Context, tid string) ([]*store.DeviceCredential, error) {
	rows, err := s.query(ctx, `SELECT `+deviceCredentialCols+` FROM device_credentials WHERE tenant_id=? ORDER BY id`, tid)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*store.DeviceCredential{}
	for rows.Next() {
		a, err := scanDeviceCredential(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}
func (s *Store) DeleteDeviceCredential(ctx context.Context, tid, id string) error {
	res, err := s.exec(ctx, `DELETE FROM device_credentials WHERE tenant_id=? AND id=?`, tid, id)
	if err != nil {
		return err
	}
	return notFoundUnless(res)
}
