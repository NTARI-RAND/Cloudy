package paidapi

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/NTARI-RAND/sohocloud-protocol/coordinator"
	"github.com/NTARI-RAND/sohocloud-protocol/employment"
	"github.com/NTARI-RAND/sohocloud-protocol/identity"

	"github.com/NTARI-RAND/Cloudy/internal/escrow"
	"github.com/NTARI-RAND/Cloudy/internal/noderelay"
	"github.com/NTARI-RAND/Cloudy/internal/paidjobs"
)

const (
	platform = "cloudy-test"
	node     = "3f2b8c1e-6a4d-4b7e-9c1f-0a2b3c4d5e6f"
	image    = "img@sha256:00"
)

type member struct {
	account string
	pub     ed25519.PublicKey
	priv    ed25519.PrivateKey
}

func newMember(t *testing.T) member {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var id [32]byte
	_, _ = rand.Read(id[:])
	return member{account: hex.EncodeToString(id[:]), pub: pub, priv: priv}
}

// upstream is a coordinator that offers the jobs Cloudy placed and accepts
// reports.
type upstream struct {
	coordinator.Coordinator
	offered []employment.Assignment
}

func (u *upstream) PollJobs(context.Context, identity.NodeID) ([]employment.Assignment, error) {
	return u.offered, nil
}
func (u *upstream) ReportJob(context.Context, employment.JobReport) error { return nil }

type fixture struct {
	t        *testing.T
	api      *API
	svc      *paidjobs.Service
	esc      *escrow.Escrow
	relay    *noderelay.Relay
	up       *upstream
	members  map[string]ed25519.PublicKey
	nodePriv ed25519.PrivateKey
	clock    time.Time
	placeErr error
	placed   []string
	srv      http.Handler
	admin    http.Handler
}

func setup(t *testing.T) *fixture {
	t.Helper()
	f := &fixture{t: t, members: map[string]ed25519.PublicKey{}, up: &upstream{},
		clock: time.Date(2027, 1, 5, 9, 0, 0, 0, time.UTC)}
	nodePub, nodePriv, _ := ed25519.GenerateKey(rand.Reader)
	f.nodePriv = nodePriv
	f.esc = escrow.New()
	f.svc = paidjobs.NewService(f.esc, func(_ context.Context, jobID string, req paidjobs.PlaceRequest) error {
		f.placed = append(f.placed, jobID)
		if f.placeErr == nil {
			f.up.offered = append(f.up.offered, employment.Assignment{JobID: jobID, NodeID: identity.NodeID(req.NodeID)})
		}
		return f.placeErr
	})
	f.svc.Now = func() time.Time { return f.clock }
	f.relay = &noderelay.Relay{Upstream: f.up, Now: func() time.Time { return f.clock }}
	if err := f.relay.Enroll(context.Background(), node, nodePub); err != nil {
		t.Fatal(err)
	}
	f.svc.Attach(f.relay, func(err error) { t.Errorf("settlement error: %v", err) })
	api, err := New(Config{Platform: platform, Service: f.svc, Escrow: f.esc,
		NodeKey:    func(id string) (ed25519.PublicKey, bool) { return f.relay.NodeKey(identity.NodeID(id)) },
		AccountKey: func(a string) (ed25519.PublicKey, bool) { p, ok := f.members[a]; return p, ok },
		Now:        func() time.Time { return f.clock }})
	if err != nil {
		t.Fatal(err)
	}
	f.api, f.srv, f.admin = api, api.Handler(), api.AdminHandler()
	return f
}

func (f *fixture) register(m member) { f.members[m.account] = m.pub }

func (f *fixture) do(h http.Handler, method, path string, body any) (int, map[string]any) {
	f.t.Helper()
	var buf bytes.Buffer
	if body != nil {
		if err := json.NewEncoder(&buf).Encode(body); err != nil {
			f.t.Fatal(err)
		}
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(method, path, &buf))
	var out map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	return rec.Code, out
}

func (f *fixture) claim(account string, at time.Time, key ed25519.PrivateKey) (int, map[string]any) {
	c := paidjobs.OwnerClaim{Platform: platform, NodeID: node, Account: account, IssuedAt: at}
	c.Sign(key)
	return f.do(f.srv, "POST", "/paid/owners", c)
}

func (f *fixture) offer(m member, at time.Time) (int, map[string]any) {
	o := paidjobs.SignedOffer{Platform: platform, NodeID: node, Producer: m.account, Rate: "0.12", DrawMilliW: 5000, IssuedAt: at}
	o.Sign(m.priv)
	return f.do(f.srv, "POST", "/paid/offers", o)
}

func (f *fixture) order(m member, maxRun time.Duration, nonce uint64) paidjobs.SignedOrder {
	o := paidjobs.SignedOrder{Platform: platform, Buyer: m.account, NodeID: node, WorkloadType: "batch_compute",
		ContainerImage: image, CPUCores: 1, RAMMB: 512, MaxRunMillis: uint64(maxRun.Milliseconds()), MaxAmount: "1", IssuedAt: f.clock, Nonce: nonce}
	o.Sign(m.priv)
	return o
}

func (f *fixture) fund(m member, amount string) {
	f.t.Helper()
	if code, out := f.do(f.admin, "POST", "/paid/admin/test-money", map[string]string{"account": m.account, "amount": amount}); code != http.StatusOK {
		f.t.Fatalf("test money: %d %v", code, out)
	}
}

// The whole member flow over HTTP: the computer names its owner, the owner
// sets prices, the operator adds test money, a buyer orders, the relay hands
// the job to the computer and passes its report, and the job is paid.
func TestPaidAPI_EndToEnd(t *testing.T) {
	f := setup(t)
	producer, buyer := newMember(t), newMember(t)
	f.register(producer)
	f.register(buyer)

	if code, out := f.claim(producer.account, f.clock, f.nodePriv); code != http.StatusOK {
		t.Fatalf("owner claim: %d %v", code, out)
	}
	code, out := f.offer(producer, f.clock)
	if code != http.StatusOK || out["price_per_hour"] != "3/5000" {
		t.Fatalf("offer: %d %v; want 200 at 3/5000 per hour", code, out)
	}
	if code, out := f.do(f.srv, "GET", "/paid/estimate?node_id="+node+"&max_run_ms=3600000", nil); code != http.StatusOK || out["amount"] != "3/5000" {
		t.Errorf("estimate: %d %v", code, out)
	}
	f.fund(buyer, "1.00")

	code, out = f.do(f.srv, "POST", "/paid/orders", f.order(buyer, time.Hour, 1))
	if code != http.StatusCreated || out["state"] != "placed" || out["held"] != "3/5000" {
		t.Fatalf("order: %d %v", code, out)
	}
	jobID := out["job_id"].(string)

	f.clock = f.clock.Add(time.Minute)
	asgs, err := f.relay.PollJobs(context.Background(), node)
	if err != nil || len(asgs) != 1 || asgs[0].JobID != jobID {
		t.Fatalf("hand-off: %+v, %v", asgs, err)
	}
	start := f.clock
	f.clock = f.clock.Add(30 * time.Minute)
	rep := employment.JobReport{JobID: jobID, NodeID: node, StartedAt: start, FinishedAt: f.clock}
	rep.Sign(f.nodePriv)
	if err := f.relay.ReportJob(context.Background(), rep); err != nil {
		t.Fatal(err)
	}

	code, out = f.do(f.srv, "GET", "/paid/jobs/"+jobID, nil)
	if code != http.StatusOK || out["state"] != "settled" || out["paid"] != "3/10000" || out["returned"] != "3/10000" || out["test_money"] != true {
		t.Errorf("job: %d %v; want settled, half paid, half returned", code, out)
	}
	if code, out := f.do(f.srv, "GET", "/paid/accounts/"+producer.account, nil); code != http.StatusOK || out["available"] != "3/10000" {
		t.Errorf("producer account: %d %v", code, out)
	}
	if !f.esc.Conserved() {
		t.Error("money not conserved")
	}
}

// Only the account the computer itself named may set its prices.
func TestPaidAPI_OnlyTheNamedOwnerSetsPrices(t *testing.T) {
	f := setup(t)
	owner, other := newMember(t), newMember(t)
	f.register(owner)
	f.register(other)

	if code, _ := f.offer(owner, f.clock); code != http.StatusForbidden {
		t.Errorf("offer before any owner claim: %d, want 403", code)
	}
	if code, _ := f.claim(owner.account, f.clock, other.priv); code != http.StatusUnauthorized {
		t.Errorf("claim signed by a member key, not the computer's: %d, want 401", code)
	}
	if code, _ := f.claim(owner.account, f.clock, f.nodePriv); code != http.StatusOK {
		t.Fatalf("owner claim: %d", code)
	}
	if code, _ := f.offer(other, f.clock); code != http.StatusForbidden {
		t.Errorf("offer by another member: %d, want 403", code)
	}
	if code, _ := f.offer(owner, f.clock); code != http.StatusOK {
		t.Errorf("offer by the owner: %d", code)
	}
	// A forged offer naming the owner but signed by someone else.
	forged := paidjobs.SignedOffer{Platform: platform, NodeID: node, Producer: owner.account, Rate: "9", DrawMilliW: 5000, IssuedAt: f.clock.Add(time.Second)}
	forged.Sign(other.priv)
	if code, _ := f.do(f.srv, "POST", "/paid/offers", forged); code != http.StatusUnauthorized {
		t.Errorf("forged offer: %d, want 401", code)
	}
}

// A computer that changes hands drops the old owner's prices, and the old
// owner can no longer set them; an old claim cannot be replayed to undo it.
func TestPaidAPI_OwnerChange(t *testing.T) {
	f := setup(t)
	first, second := newMember(t), newMember(t)
	f.register(first)
	f.register(second)
	firstClaimAt := f.clock
	f.claim(first.account, firstClaimAt, f.nodePriv)
	f.offer(first, f.clock)

	f.clock = f.clock.Add(time.Minute)
	if code, _ := f.claim(second.account, f.clock, f.nodePriv); code != http.StatusOK {
		t.Fatalf("new owner claim: %d", code)
	}
	if code, _ := f.do(f.srv, "GET", "/paid/offers/"+node, nil); code != http.StatusNotFound {
		t.Errorf("old owner's offer after the change: %d, want 404", code)
	}
	if code, _ := f.offer(first, f.clock); code != http.StatusForbidden {
		t.Errorf("old owner sets prices: %d, want 403", code)
	}
	// Replaying the first claim (still within the clock window) is refused.
	c := paidjobs.OwnerClaim{Platform: platform, NodeID: node, Account: first.account, IssuedAt: firstClaimAt}
	c.Sign(f.nodePriv)
	if code, _ := f.do(f.srv, "POST", "/paid/owners", c); code != http.StatusConflict {
		t.Errorf("replayed old claim: %d, want 409", code)
	}
	if code, _ := f.offer(second, f.clock); code != http.StatusOK {
		t.Errorf("new owner sets prices: %d", code)
	}
}

func TestPaidAPI_StaleAndReplayedMessagesRefused(t *testing.T) {
	f := setup(t)
	producer, buyer := newMember(t), newMember(t)
	f.register(producer)
	f.register(buyer)
	if code, _ := f.claim(producer.account, f.clock.Add(-10*time.Minute), f.nodePriv); code != http.StatusBadRequest {
		t.Errorf("stale claim: %d, want 400", code)
	}
	f.claim(producer.account, f.clock, f.nodePriv)
	f.offer(producer, f.clock.Add(time.Second))
	if code, _ := f.offer(producer, f.clock); code != http.StatusConflict {
		t.Errorf("older offer replayed: %d, want 409", code)
	}
	f.fund(buyer, "1")
	ord := f.order(buyer, time.Hour, 7)
	if code, _ := f.do(f.srv, "POST", "/paid/orders", ord); code != http.StatusCreated {
		t.Fatalf("order: %d", code)
	}
	if code, _ := f.do(f.srv, "POST", "/paid/orders", ord); code != http.StatusConflict {
		t.Errorf("the same order again: %d, want 409", code)
	}
	if code, _ := f.do(f.srv, "POST", "/paid/orders", f.order(buyer, time.Hour, 8)); code != http.StatusCreated {
		t.Errorf("a second order with a new nonce: %d, want 201", code)
	}
	if len(f.placed) != 2 {
		t.Errorf("placed %d jobs, want 2", len(f.placed))
	}
	other := paidjobs.SignedOrder{Platform: platform, Buyer: buyer.account, NodeID: node, WorkloadType: "batch_compute", MaxRunMillis: 1000, MaxAmount: "1", IssuedAt: f.clock, Nonce: 9}
	other.Sign(producer.priv)
	if code, _ := f.do(f.srv, "POST", "/paid/orders", other); code != http.StatusUnauthorized {
		t.Errorf("order signed by someone else: %d, want 401", code)
	}
	wrongPlatform := f.order(buyer, time.Hour, 10)
	wrongPlatform.Platform = "elsewhere"
	wrongPlatform.Sign(buyer.priv)
	if code, _ := f.do(f.srv, "POST", "/paid/orders", wrongPlatform); code != http.StatusBadRequest {
		t.Errorf("order for another platform: %d, want 400", code)
	}
}

func TestPaidAPI_OrderOutcomes(t *testing.T) {
	f := setup(t)
	producer, buyer := newMember(t), newMember(t)
	f.register(producer)
	f.register(buyer)
	f.claim(producer.account, f.clock, f.nodePriv)
	f.offer(producer, f.clock)

	if code, _ := f.do(f.srv, "POST", "/paid/orders", f.order(buyer, time.Hour, 1)); code != http.StatusConflict {
		t.Errorf("no test money: %d, want 409", code)
	}
	f.fund(buyer, "1")
	f.fund(producer, "1")
	if code, _ := f.do(f.srv, "POST", "/paid/orders", f.order(producer, time.Hour, 2)); code != http.StatusConflict {
		t.Errorf("own computer: %d, want 409", code)
	}
	if code, _ := f.do(f.srv, "POST", "/paid/orders", f.order(buyer, 25*time.Hour, 3)); code != http.StatusBadRequest {
		t.Errorf("max run over 24h: %d, want 400", code)
	}
	f.placeErr = errors.New("timeout")
	code, out := f.do(f.srv, "POST", "/paid/orders", f.order(buyer, time.Hour, 4))
	if code != http.StatusAccepted || out["state"] != "placing" {
		t.Errorf("unclear placement: %d %v; want 202, placing", code, out)
	}
	f.placeErr = &paidjobs.RefusedError{Status: 409, Reason: "offline"}
	if code, _ := f.do(f.srv, "POST", "/paid/orders", f.order(buyer, time.Hour, 5)); code != http.StatusConflict {
		t.Errorf("refused placement: %d, want 409", code)
	}
	if code, _ := f.do(f.srv, "POST", "/paid/orders", map[string]any{"buyer": buyer.account, "price": 1}); code != http.StatusBadRequest {
		t.Errorf("unknown field: %d, want 400", code)
	}
}

// The test-money route exists only on the admin handler.
func TestPaidAPI_TestMoneyOnlyOnAdmin(t *testing.T) {
	f := setup(t)
	m := newMember(t)
	f.register(m)
	if code, _ := f.do(f.srv, "POST", "/paid/admin/test-money", map[string]string{"account": m.account, "amount": "5"}); code == http.StatusOK {
		t.Error("test money was added through the member handler")
	}
	if code, _ := f.do(f.admin, "POST", "/paid/admin/test-money", map[string]string{"account": newMember(t).account, "amount": "5"}); code != http.StatusNotFound {
		t.Errorf("test money for an unregistered account: %d, want 404", code)
	}
	for _, amt := range []string{"-1", "1e9", "1/3", "abc"} {
		if code, _ := f.do(f.admin, "POST", "/paid/admin/test-money", map[string]string{"account": m.account, "amount": amt}); code != http.StatusBadRequest {
			t.Errorf("amount %q: %d, want 400", amt, code)
		}
	}
	f.fund(m, "2.50")
	if code, out := f.do(f.srv, "GET", "/paid/accounts/"+m.account, nil); code != http.StatusOK || out["available"] != "5/2" {
		t.Errorf("balance: %d %v", code, out)
	}
}

// A huge max_run_ms must be refused, not wrap around into a small duration
// that passes the 24-hour limit (checked before converting).
func TestPaidAPI_HugeMaxRunRefused(t *testing.T) {
	f := setup(t)
	producer, buyer := newMember(t), newMember(t)
	f.register(producer)
	f.register(buyer)
	f.claim(producer.account, f.clock, f.nodePriv)
	f.offer(producer, f.clock)
	f.fund(buyer, "1")
	// 18446744073710 ms is about 2^64 ns: converted first, it wraps to ~0.4 ms.
	for _, ms := range []string{"18446744073710", "18446744073709551615", "86400001", "0"} {
		if code, out := f.do(f.srv, "GET", "/paid/estimate?node_id="+node+"&max_run_ms="+ms, nil); code != http.StatusBadRequest {
			t.Errorf("estimate max_run_ms=%s: %d %v; want 400", ms, code, out)
		}
	}
	for i, ms := range []uint64{18446744073710, 1<<64 - 1, 86400001} {
		o := f.order(buyer, time.Hour, uint64(100+i))
		o.MaxRunMillis = ms
		o.Sign(buyer.priv)
		if code, out := f.do(f.srv, "POST", "/paid/orders", o); code != http.StatusBadRequest {
			t.Errorf("order max_run_ms=%d: %d %v; want 400", ms, code, out)
		}
	}
	if code, _ := f.do(f.srv, "GET", "/paid/estimate?node_id="+node+"&max_run_ms=86400000", nil); code != http.StatusOK {
		t.Errorf("exactly 24 hours: %d, want 200", code)
	}
	if len(f.placed) != 0 {
		t.Errorf("an order with a huge maximum reached the coordinator: %v", f.placed)
	}
}

// The buyer's signed maximum: a price rise after the estimate refuses the
// order and holds nothing; malformed maximums are refused before parsing
// (no exponents, no signs).
func TestPaidAPI_BuyersMaximumPrice(t *testing.T) {
	f := setup(t)
	producer, buyer := newMember(t), newMember(t)
	f.register(producer)
	f.register(buyer)
	f.claim(producer.account, f.clock, f.nodePriv)
	f.offer(producer, f.clock)
	f.fund(buyer, "1")
	_, est := f.do(f.srv, "GET", "/paid/estimate?node_id="+node+"&max_run_ms=3600000", nil)
	saw := est["amount"].(string)

	dearer := paidjobs.SignedOffer{Platform: platform, NodeID: node, Producer: producer.account, Rate: "0.24", DrawMilliW: 5000, IssuedAt: f.clock.Add(time.Second)}
	dearer.Sign(producer.priv)
	if code, _ := f.do(f.srv, "POST", "/paid/offers", dearer); code != http.StatusOK {
		t.Fatalf("price rise: %d", code)
	}
	o := f.order(buyer, time.Hour, 1)
	o.MaxAmount = saw
	o.Sign(buyer.priv)
	if code, out := f.do(f.srv, "POST", "/paid/orders", o); code != http.StatusConflict {
		t.Errorf("order after a price rise: %d %v; want 409", code, out)
	}
	if _, out := f.do(f.srv, "GET", "/paid/accounts/"+buyer.account, nil); out["available"] != "1" {
		t.Errorf("buyer balance after a refused order = %v; want 1", out["available"])
	}
	for i, bad := range []string{"", "-1", "1e999999999", "1/0", "abc", " 1", "0x10"} {
		o := f.order(buyer, time.Hour, uint64(10+i))
		o.MaxAmount = bad
		o.Sign(buyer.priv)
		if code, _ := f.do(f.srv, "POST", "/paid/orders", o); code != http.StatusBadRequest {
			t.Errorf("max_amount %q: %d, want 400", bad, code)
		}
	}
	if len(f.placed) != 0 {
		t.Errorf("a refused order reached the coordinator: %v", f.placed)
	}
}
