package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"github.com/zeroauthy/zeroauthy/internal/keys"
	"github.com/zeroauthy/zeroauthy/internal/storage"
	"github.com/zeroauthy/zeroauthy/internal/store"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestKeysCommands(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	cfg := filepath.Join(dir, "config.yaml")
	dsn := "sqlite://" + filepath.Join(dir, "keys.db")
	root := make([]byte, 32)
	rand.Read(root)
	if err := os.WriteFile(cfg, []byte("server:\n  system_host: system.localhost\nstorage:\n  dsn: "+dsn+"\nsecurity:\n  master_key: "+base64.StdEncoding.EncodeToString(root)+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	runMigrate(t, cfg)
	s, err := storage.Open(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	if err = s.Tenants().Create(ctx, &store.Tenant{ID: "t", Name: "tenant"}); err != nil {
		t.Fatal(err)
	}
	native, _ := keys.NewLocalWrapper(root)
	blob, err := keys.SealClientSecret(native, "t", "c", "secret")
	if err != nil {
		t.Fatal(err)
	}
	if err = s.Clients().Create(ctx, &store.Client{TenantID: "t", ClientID: "c", Secrets: []store.ClientSecret{{Sealed: blob}}}); err != nil {
		t.Fatal(err)
	}
	s.Close()
	call := func(op string) string {
		t.Helper()
		cmd := newRootCmd()
		var out bytes.Buffer
		cmd.SetOut(&out)
		cmd.SetArgs([]string{"keys", op, "--config", cfg})
		if err := cmd.Execute(); err != nil {
			t.Fatal(err)
		}
		return out.String()
	}
	if out := call("status"); !strings.Contains(out, keys.RootKID(root)+" 1") {
		t.Fatalf("legacy count %q", out)
	}
	if out := call("rewrap"); !strings.Contains(out, "record envelopes rewrapped: 1") {
		t.Fatalf("conversion count %q", out)
	}
	if out := call("rewrap"); !strings.Contains(out, "record envelopes rewrapped: 0") {
		t.Fatalf("idempotence %q", out)
	}
}
