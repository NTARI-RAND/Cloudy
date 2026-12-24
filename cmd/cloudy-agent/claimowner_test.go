package main

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/NTARI-RAND/Cloudy/internal/paidjobs"
)

func TestClaimOwner_SignedByTheNodeKey(t *testing.T) {
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "node.key")
	account := strings.Repeat("ab", 32)
	const node = "3f2b8c1e-6a4d-4b7e-9c1f-0a2b3c4d5e6f"

	if err := claimOwner(&bytes.Buffer{}, "cloudy", node, keyPath, account, time.Now()); err == nil {
		t.Error("a claim was made without an existing node key")
	}
	priv, err := loadOrCreateKey(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := claimOwner(&bytes.Buffer{}, "cloudy", node, keyPath, "not-hex", time.Now()); err == nil {
		t.Error("a claim was made for a malformed account")
	}
	var out bytes.Buffer
	if err := claimOwner(&out, "cloudy", node, keyPath, account, time.Now()); err != nil {
		t.Fatal(err)
	}
	var c paidjobs.OwnerClaim
	if err := json.Unmarshal(out.Bytes(), &c); err != nil {
		t.Fatal(err)
	}
	if c.NodeID != node || c.Account != account || c.Platform != "cloudy" || !c.Verify(priv.Public().(ed25519.PublicKey)) {
		t.Errorf("claim = %+v; want one for this node and account, verifying under the node key", c)
	}
}
