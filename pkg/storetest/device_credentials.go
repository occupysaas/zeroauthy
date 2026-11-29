package storetest

import (
	"context"
	"errors"
	"testing"

	"github.com/zeroauthy/zeroauthy/internal/store"
)

func testDeviceCredentials(t *testing.T, f Factory) {
	s := open(t, f)
	ctx := context.Background()
	repo, err := store.DeviceCredentials(ctx, s)
	mustNoErr(t, err)
	for _, tid := range []string{"a", "b"} {
		mustNoErr(t, s.Tenants().Create(ctx, newTenant(tid)))
	}
	a := &store.DeviceCredential{TenantID: "ten_a", ID: "dcr_a", UserID: "auth0|u1", ClientID: "c1", DeviceID: "device", DeviceName: "name", Value: "public-data"}
	mustNoErr(t, repo.CreateDeviceCredential(ctx, a))
	a.Value = "changed"
	got, err := repo.GetDeviceCredential(ctx, "ten_a", "dcr_a")
	mustNoErr(t, err)
	mustEqual(t, got.Value, "public-data")
	got.Value = "mutated"
	got, err = repo.GetDeviceCredential(ctx, "ten_a", "dcr_a")
	mustNoErr(t, err)
	mustEqual(t, got.Value, "public-data")
	duplicate := a.Clone()
	duplicate.ID = "other"
	mustErrIs(t, repo.CreateDeviceCredential(ctx, duplicate), store.ErrConflict)
	_, err = repo.GetDeviceCredential(ctx, "ten_b", "dcr_a")
	mustErrIs(t, err, store.ErrNotFound)
	mustErrIs(t, repo.DeleteDeviceCredential(ctx, "ten_b", "dcr_a"), store.ErrNotFound)
	b := a.Clone()
	b.TenantID = "ten_b"
	mustNoErr(t, repo.CreateDeviceCredential(ctx, b))
	err = s.WithTx(ctx, func(tx store.Store) error {
		r, e := store.DeviceCredentials(ctx, tx)
		if e != nil {
			return e
		}
		if e = r.DeleteDeviceCredential(ctx, "ten_a", "dcr_a"); e != nil {
			return e
		}
		return store.ErrInvalid
	})
	mustErrIs(t, err, store.ErrInvalid)
	_, err = repo.GetDeviceCredential(ctx, "ten_a", "dcr_a")
	mustNoErr(t, err)
	mustNoErr(t, s.Users().Create(ctx, newUser("ten_a", "u1", "u@example.test", "")))
	mustNoErr(t, s.Users().Delete(ctx, "ten_a", "auth0|u1"))
	_, err = repo.GetDeviceCredential(ctx, "ten_a", "dcr_a")
	mustErrIs(t, err, store.ErrNotFound)
	mustNoErr(t, repo.CreateDeviceCredential(ctx, a))
	mustNoErr(t, s.Clients().Create(ctx, newClient("ten_a", "c1")))
	mustNoErr(t, s.Clients().Delete(ctx, "ten_a", "c1"))
	_, err = repo.GetDeviceCredential(ctx, "ten_a", "dcr_a")
	mustErrIs(t, err, store.ErrNotFound)
	mustNoErr(t, repo.CreateDeviceCredential(ctx, a))
	mustNoErr(t, s.Tenants().Delete(ctx, "ten_a"))
	list, err := repo.ListDeviceCredentials(ctx, "ten_a")
	mustNoErr(t, err)
	mustEqual(t, len(list), 0)
	if _, err = repo.GetDeviceCredential(ctx, "ten_b", "dcr_a"); errors.Is(err, store.ErrNotFound) {
		t.Fatal("cascade crossed tenant boundary")
	}
	mustNoErr(t, err)
	mustNoErr(t, repo.DeleteDeviceCredential(ctx, "ten_b", "dcr_a"))
	mustErrIs(t, repo.DeleteDeviceCredential(ctx, "ten_b", "dcr_a"), store.ErrNotFound)
}
