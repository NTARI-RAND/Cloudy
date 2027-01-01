package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/NTARI-RAND/Cloudy/internal/economy"
	"github.com/NTARI-RAND/Cloudy/internal/paidjobs"
)

func accountFor(pub []byte) string {
	id := economy.AccountIDFor("p", pub)
	return hex.EncodeToString(id[:])
}

// fakeCloudyd answers the routes the tool calls and records what it was sent.
type fakeCloudyd struct {
	mu       sync.Mutex
	hasOffer bool
	posts    []string
	order    paidjobs.SignedOrder
}

func (f *fakeCloudyd) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	reply := func(code int, v any) {
		w.WriteHeader(code)
		_ = json.NewEncoder(w).Encode(v)
	}
	if r.Method == http.MethodPost {
		f.posts = append(f.posts, r.URL.Path)
	}
	switch {
	case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/paid/offers/"):
		if f.hasOffer {
			reply(200, map[string]string{"producer": "real-owner"})
		} else {
			reply(404, map[string]string{"error": "no offer"})
		}
	case r.URL.Path == "/api/v1/members":
		var req map[string]string
		_ = json.NewDecoder(r.Body).Decode(&req)
		pub, _ := hex.DecodeString(req["public_key"])
		reply(200, map[string]string{"account_id": accountFor(pub)})
	case r.URL.Path == "/paid/owners", r.URL.Path == "/paid/admin/test-money":
		reply(200, map[string]string{})
	case r.URL.Path == "/paid/offers":
		reply(200, map[string]string{"price_per_hour": "3/5000"})
	case r.URL.Path == "/paid/estimate":
		reply(200, map[string]any{"amount": "3/5000"})
	case r.URL.Path == "/paid/orders":
		_ = json.NewDecoder(r.Body).Decode(&f.order)
		reply(201, map[string]any{"job_id": "job-1", "held": "3/5000"})
	case strings.HasPrefix(r.URL.Path, "/paid/jobs/"):
		reply(200, map[string]any{"state": "settled", "paid_ms": 1, "held": "3/5000", "paid": "1/6000000000", "returned": "3599999/6000000000"})
	default:
		reply(404, nil)
	}
}

func pilotArgs(t *testing.T, url string, extra ...string) []string {
	t.Helper()
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	key := filepath.Join(t.TempDir(), "node.key")
	if err := os.WriteFile(key, []byte(hex.EncodeToString(priv.Seed())+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return append([]string{"-cloudyd", url, "-admin", url, "-platform", "p", "-node", "3f2b8c1e-6a4d-4b7e-9c1f-0a2b3c4d5e6f",
		"-node-key", key, "-image", "img@sha256:00", "-wait", "5s"}, extra...)
}

// The tool must not take a computer from its real owner (#59 review, point
// 3): with an existing offer it stops before writing anything, unless
// -replace-owner is given.
func TestPilot_DoesNotReplaceAnExistingOwner(t *testing.T) {
	f := &fakeCloudyd{hasOffer: true}
	srv := httptest.NewServer(f)
	defer srv.Close()
	if err := run(pilotArgs(t, srv.URL)); err == nil || !strings.Contains(err.Error(), "already has an owner") {
		t.Fatalf("run with an existing offer = %v; want a refusal", err)
	}
	if len(f.posts) != 0 {
		t.Errorf("the tool wrote %v before refusing", f.posts)
	}
	if err := run(pilotArgs(t, srv.URL, "-replace-owner")); err != nil {
		t.Fatalf("run with -replace-owner = %v", err)
	}
}

// The order the tool signs accepts at most the estimate it was shown
// (#59 review, point 2).
func TestPilot_OrderCarriesTheEstimate(t *testing.T) {
	f := &fakeCloudyd{}
	srv := httptest.NewServer(f)
	defer srv.Close()
	if err := run(pilotArgs(t, srv.URL)); err != nil {
		t.Fatal(err)
	}
	if f.order.MaxAmount != "3/5000" || f.order.MaxRunMillis != 3600000 {
		t.Errorf("order = max %q for %d ms; want 3/5000 for 3600000", f.order.MaxAmount, f.order.MaxRunMillis)
	}
}
