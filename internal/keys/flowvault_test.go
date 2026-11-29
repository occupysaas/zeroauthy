package keys

import (
	"bytes"
	"testing"
)

// TestFlowVaultSetupBound: a sealed vault setup opens only under its tenant
// and connection.
func TestFlowVaultSetupBound(t *testing.T) {
	w, err := NewLocalWrapper(bytes.Repeat([]byte{5}, 32))
	if err != nil {
		t.Fatal(err)
	}
	setup := []byte(`{"type":"BEARER","token":"tok-value"}`)
	sealed, err := SealFlowVaultSetup(w, "t1", "ac_1", setup)
	if err != nil || bytes.Contains(sealed, []byte("tok-value")) {
		t.Fatalf("%v", err)
	}
	if got, err := OpenFlowVaultSetup(w, "t1", "ac_1", sealed); err != nil || !bytes.Equal(got, setup) {
		t.Fatalf("%q %v", got, err)
	}
	for _, b := range [][2]string{{"t2", "ac_1"}, {"t1", "ac_2"}} {
		if _, err := OpenFlowVaultSetup(w, b[0], b[1], sealed); err == nil {
			t.Fatalf("opened under %v", b)
		}
	}
	if _, err := SealFlowVaultSetup(nil, "t1", "ac_1", setup); err == nil {
		t.Fatal("sealed without a wrapper")
	}
}
