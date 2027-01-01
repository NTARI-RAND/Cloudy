package main

import (
	"net/http"
	"testing"

	"github.com/NTARI-RAND/Cloudy/internal/consumerapi"
	"github.com/NTARI-RAND/Cloudy/internal/noderelay"
)

// The test-money route has no login, so it must never listen beyond this
// machine.
func TestLocalOnly_AdminAddress(t *testing.T) {
	for _, ok := range []string{"127.0.0.1:8089", "[::1]:8089", "localhost:8089"} {
		if err := localOnly(ok); err != nil {
			t.Errorf("%s refused: %v", ok, err)
		}
	}
	for _, bad := range []string{":8089", "0.0.0.0:8089", "192.168.0.128:8089", "[::]:8089", "example.org:8089", "8089"} {
		if err := localOnly(bad); err == nil {
			t.Errorf("%s accepted; want refused", bad)
		}
	}
}

// newPaid attaches all three relay hooks: without the hand-off hook, a job
// Cloudy canceled could still be handed to a computer.
func TestNewPaid_AttachesRelayHooks(t *testing.T) {
	members, err := consumerapi.NewServer("cloudy")
	if err != nil {
		t.Fatal(err)
	}
	relay := &noderelay.Relay{}
	if _, err := newPaid("cloudy", "http://127.0.0.1:1", func(*http.Request) error { return nil }, relay, members); err != nil {
		t.Fatal(err)
	}
	if relay.OnHandOff == nil || relay.OnReport == nil || relay.OnDecline == nil {
		t.Error("newPaid left a relay hook unset")
	}
}
