package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"time"

	"github.com/NTARI-RAND/Cloudy/internal/paidjobs"
)

var accountHex = regexp.MustCompile(`^[0-9a-f]{64}$`)

// claimOwner writes this computer's signed owner claim to out: "this
// computer's earnings go to account". It signs with the node key the agent
// already uses, so only whoever controls this computer can make it. The
// member then sends it to cloudyd (POST /paid/owners) before setting prices.
// The key must already exist: a new key would not match the enrolled one.
func claimOwner(out io.Writer, platform, nodeID, keyPath, account string, now time.Time) error {
	if !accountHex.MatchString(account) {
		return fmt.Errorf("-claim-owner wants your 64-character lowercase hex account ID")
	}
	if _, err := os.Stat(keyPath); errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("node key %s not found: run the agent with -coordinator first so this computer is enrolled", keyPath)
	}
	priv, err := loadOrCreateKey(keyPath)
	if err != nil {
		return err
	}
	c := paidjobs.OwnerClaim{Platform: platform, NodeID: nodeID, Account: account, IssuedAt: now.UTC()}
	c.Sign(priv)
	enc := json.NewEncoder(out)
	enc.SetIndent("", "  ")
	return enc.Encode(c)
}
