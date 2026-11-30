package config

import (
	"crypto/rand"
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestPreviousMasterKeys(t *testing.T) {
	file := filepath.Join(t.TempDir(), "previous")
	key := make([]byte, 32)
	rand.Read(key)
	text := base64.StdEncoding.EncodeToString(key)
	if err := os.WriteFile(file, []byte(text+"\n\n"+text+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	got, err := (Security{PreviousMasterKeysFile: file}).PreviousMasterKeyBytes()
	if err != nil || len(got) != 2 || string(got[0]) != string(key) {
		t.Fatalf("load: %v", err)
	}
	bad := text + "invalid"
	os.WriteFile(file, []byte(bad), 0600)
	if _, err = (Security{PreviousMasterKeysFile: file}).PreviousMasterKeyBytes(); err == nil || strings.Contains(err.Error(), bad) {
		t.Fatalf("invalid key error %v", err)
	}
}
