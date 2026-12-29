//go:build windows

package clientcore

import "testing"

func TestUnprotectEmptyDPAPICiphertextReturnsError(t *testing.T) {
	if out, err := unprotectBytes([]byte(dpapiMagic)); err == nil {
		t.Fatalf("expected error for empty DPAPI ciphertext, got out=%x err=nil", out)
	}
	if out, err := unprotectBytes([]byte(legacyDpapiMagic + "   ")); err == nil {
		t.Fatalf("expected error for whitespace-only legacy DPAPI ciphertext, got out=%x err=nil", out)
	}
}
