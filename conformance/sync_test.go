package conformance

import (
	"bytes"
	"os"
	"testing"
)

// TestFixtureMatchesRustCheckout keeps the two repository copies identical
// when both are checked out side by side. A standalone Go clone skips it.
func TestFixtureMatchesRustCheckout(t *testing.T) {
	local, err := os.ReadFile("vectors.json")
	if err != nil {
		t.Fatalf("read local vectors: %v", err)
	}
	candidates := []string{
		os.Getenv("AUTH_RUST_CONFORMANCE_VECTORS"),
		"../../work/iron-auth-mail/conformance/vectors.json",
		"../../iron/conformance/vectors.json",
	}
	for _, path := range candidates {
		if path == "" {
			continue
		}
		other, err := os.ReadFile(path)
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			t.Fatalf("read %s: %v", path, err)
		}
		if !bytes.Equal(local, other) {
			t.Fatalf("conformance copies drifted: %s; update both vectors.json files in one change", path)
		}
		return
	}
	t.Skip("no sibling Rust checkout; set AUTH_RUST_CONFORMANCE_VECTORS to compare")
}
