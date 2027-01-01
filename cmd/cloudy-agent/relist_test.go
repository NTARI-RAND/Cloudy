package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"sync"
	"testing"

	"github.com/NTARI-RAND/sohocloud-protocol/coordinator"
	"github.com/NTARI-RAND/sohocloud-protocol/identity"
	"github.com/NTARI-RAND/sohocloud-protocol/listing"
	"github.com/NTARI-RAND/sohocloud-protocol/liveness"

	"github.com/NTARI-RAND/Cloudy/internal/contribute"
	"github.com/NTARI-RAND/Cloudy/internal/noderelay"
)

// forgetful behaves like SoHoLINK's node registry: it keeps listed nodes in
// memory, refuses heartbeats from nodes it has not listed, and forgets every
// listing when it restarts.
type forgetful struct {
	coordinator.Coordinator
	mu       sync.Mutex
	listed   map[identity.NodeID]bool
	down     bool // unreachable: every call fails
	listings int
	beats    int
}

var errUnlisted = errors.New("sohocloud: POST /v0/heartbeat: status 500: heartbeat: node not found (submit a listing first)")
var errDown = errors.New("connection refused")

func (f *forgetful) SubmitListing(_ context.Context, l listing.CapabilityListing) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.down {
		return errDown
	}
	f.listed[l.NodeID] = true
	f.listings++
	return nil
}

func (f *forgetful) Heartbeat(_ context.Context, h liveness.Heartbeat) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.down {
		return errDown
	}
	if !f.listed[h.NodeID] {
		return errUnlisted
	}
	f.beats++
	return nil
}

func (f *forgetful) restart() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.listed = map[identity.NodeID]bool{}
}

func (f *forgetful) isListed(n identity.NodeID) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.listed[n]
}

func relistLoop(t *testing.T, c coordinator.Coordinator, node identity.NodeID, key ed25519.PrivateKey) *Loop {
	t.Helper()
	reg, err := contribute.NewRegistry(contribute.NodeContract{NodeID: string(node), Placement: contribute.Pinned, Kinds: []contribute.WorkloadKind{contribute.Compute}})
	if err != nil {
		t.Fatal(err)
	}
	if err := reg.Register(echoExecutor{}); err != nil {
		t.Fatal(err)
	}
	return &Loop{Agent: NewAgent(reg, func() bool { return false }, nil), Coord: c, Node: node, Key: key, Class: listing.ClassStandard}
}

// Cloudy #41: after the coordinator restarts and forgets the node, the next
// heartbeat lists the node again and gets through, without restarting the
// agent.
func TestBeat_ListsAgainAfterCoordinatorRestart(t *testing.T) {
	const node identity.NodeID = "3f2b8c1e-6a4d-4b7e-9c1f-0a2b3c4d5e6f"
	_, key, _ := ed25519.GenerateKey(rand.Reader)
	f := &forgetful{listed: map[identity.NodeID]bool{}}
	l := relistLoop(t, f, node, key)
	ctx := context.Background()
	if err := l.List(ctx); err != nil {
		t.Fatal(err)
	}
	if err := l.Beat(ctx); err != nil {
		t.Fatal(err)
	}

	f.restart()
	if err := l.Beat(ctx); err != nil {
		t.Fatalf("beat after the coordinator restarted = %v; want it to list again and get through", err)
	}
	if !f.isListed(node) || f.beats != 2 || f.listings != 2 {
		t.Errorf("listed %v, %d heartbeats, %d listings; want listed, 2, 2", f.isListed(node), f.beats, f.listings)
	}
	// Steady state: no extra listings while heartbeats are accepted.
	if err := l.Beat(ctx); err != nil || f.listings != 2 {
		t.Errorf("steady beat = %v with %d listings; want nil and still 2", err, f.listings)
	}
}

// While the coordinator is down, beats fail; the first beat after it comes
// back (having forgotten everything) lists first and gets through.
func TestBeat_CoordinatorDownThenBack(t *testing.T) {
	const node identity.NodeID = "3f2b8c1e-6a4d-4b7e-9c1f-0a2b3c4d5e6f"
	_, key, _ := ed25519.GenerateKey(rand.Reader)
	f := &forgetful{listed: map[identity.NodeID]bool{}}
	l := relistLoop(t, f, node, key)
	ctx := context.Background()
	if err := l.List(ctx); err != nil {
		t.Fatal(err)
	}
	f.down = true
	if err := l.Beat(ctx); err == nil {
		t.Fatal("beat while the coordinator is down succeeded")
	}
	f.down = false
	f.restart()
	if err := l.Beat(ctx); err != nil {
		t.Fatalf("first beat after the coordinator came back = %v", err)
	}
	if !f.isListed(node) {
		t.Error("node not listed again after the coordinator came back")
	}
}

// The same through Cloudy's relay (the production path, decision 0001): the
// relay passes the refusal back, and the listing and retried heartbeat go
// through it to the restarted coordinator.
func TestBeat_ListsAgainThroughRelay(t *testing.T) {
	const node identity.NodeID = "3f2b8c1e-6a4d-4b7e-9c1f-0a2b3c4d5e6f"
	pub, key, _ := ed25519.GenerateKey(rand.Reader)
	f := &forgetful{listed: map[identity.NodeID]bool{}}
	r := &noderelay.Relay{Upstream: f}
	ctx := context.Background()
	if err := r.Enroll(ctx, node, pub); err != nil {
		t.Fatal(err)
	}
	l := relistLoop(t, r, node, key)
	if err := l.List(ctx); err != nil {
		t.Fatal(err)
	}
	f.restart()
	if err := l.Beat(ctx); err != nil {
		t.Fatalf("beat through the relay after the coordinator restarted = %v", err)
	}
	if !f.isListed(node) || f.beats != 1 {
		t.Errorf("listed %v, %d heartbeats; want listed again and the retried heartbeat through", f.isListed(node), f.beats)
	}
}
