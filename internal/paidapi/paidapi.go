// Package paidapi is the member-facing HTTP surface for paid jobs
// (internal/paidjobs), served by cloudyd next to the consumer API.
//
// Trust model, as in internal/consumerapi: member keys never reach Cloudy.
// Every write arrives signed and is only verified here.
//
//   - A computer names its owner with an OwnerClaim signed by the computer's
//     own node key (cloudy-agent -claim-owner). Only the account it names may
//     set prices for it. This closes the gap named in CONFORMANCE.md: without
//     it, one member could redirect another member's earnings.
//   - A producer sets prices with a SignedOffer (member key).
//   - A buyer orders with a SignedOrder (member key).
//
// Each signed message must be fresh (IssuedAt within MaxSkew of Cloudy's
// clock). Owner claims and offers for a computer must each be newer than the
// last one accepted, so an old one cannot be replayed to undo a change; the
// exact same order is accepted once.
//
// Reads are public, as in the consumer API: offers, estimates and jobs carry
// account IDs and amounts, no personal information.
//
// Money is test money (internal/escrow). It enters only through the admin
// handler, which cloudyd serves on a separate local-only address.
package paidapi

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"math/big"
	"net/http"
	"regexp"
	"strconv"
	"sync"
	"time"

	"github.com/NTARI-RAND/sohocloud-protocol/identity"

	"github.com/NTARI-RAND/Cloudy/internal/escrow"
	"github.com/NTARI-RAND/Cloudy/internal/noderelay"
	"github.com/NTARI-RAND/Cloudy/internal/paidjobs"
	"github.com/NTARI-RAND/Cloudy/internal/pricing"
)

// Defaults for Config.
const (
	// DefaultMaxSkew is how far a signed message's IssuedAt may be from
	// Cloudy's clock.
	DefaultMaxSkew = 5 * time.Minute
	// MaxRunLimit is the longest maximum run time an order may ask for.
	MaxRunLimit = 24 * time.Hour
)

// Config wires the API to the paid-jobs service and the key directories.
type Config struct {
	Platform string
	Service  *paidjobs.Service
	Escrow   *escrow.Escrow
	// NodeKey returns an enrolled computer's public key (the relay's).
	NodeKey func(nodeID string) (ed25519.PublicKey, bool)
	// AccountKey returns a registered member's public key by account ID
	// (hex), from the consumer API's directory.
	AccountKey func(account string) (ed25519.PublicKey, bool)
	Now        func() time.Time // nil: time.Now
	MaxSkew    time.Duration    // 0: DefaultMaxSkew
}

// API serves paid jobs. Create it with New.
type API struct {
	cfg Config

	mu       sync.Mutex
	owners   map[string]owner     // by node ID
	offerAt  map[string]time.Time // last accepted offer's IssuedAt, by node ID
	seenSigs map[[32]byte]time.Time
}

type owner struct {
	account  string
	issuedAt time.Time
}

// New returns an API for cfg. Platform, Service, Escrow, NodeKey and
// AccountKey are required.
func New(cfg Config) (*API, error) {
	if cfg.Platform == "" || cfg.Service == nil || cfg.Escrow == nil || cfg.NodeKey == nil || cfg.AccountKey == nil {
		return nil, errors.New("paidapi: platform, service, escrow, node keys and account keys are required")
	}
	return &API{cfg: cfg, owners: map[string]owner{}, offerAt: map[string]time.Time{}, seenSigs: map[[32]byte]time.Time{}}, nil
}

func (a *API) now() time.Time {
	if a.cfg.Now != nil {
		return a.cfg.Now()
	}
	return time.Now()
}

func (a *API) skew() time.Duration {
	if a.cfg.MaxSkew > 0 {
		return a.cfg.MaxSkew
	}
	return DefaultMaxSkew
}

// Handler serves the member routes.
func (a *API) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /paid/owners", a.handleOwner)
	mux.HandleFunc("POST /paid/offers", a.handleOffer)
	mux.HandleFunc("GET /paid/offers/{node}", a.handleGetOffer)
	mux.HandleFunc("GET /paid/estimate", a.handleEstimate)
	mux.HandleFunc("POST /paid/orders", a.handleOrder)
	mux.HandleFunc("GET /paid/jobs/{id}", a.handleGetJob)
	mux.HandleFunc("GET /paid/accounts/{id}", a.handleAccount)
	return mux
}

// AdminHandler serves the operator-only route that adds test money. cloudyd
// serves it on a separate, local-only address, never on the member address.
func (a *API) AdminHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /paid/admin/test-money", a.handleTestMoney)
	return mux
}

// Maintain runs the paid-jobs upkeep every interval until ctx ends: it
// retries placements whose result is unknown and closes holds past their
// time limits.
func (a *API) Maintain(ctx context.Context, every time.Duration) {
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			a.cfg.Service.RetryPlacing(ctx)
			a.cfg.Service.ExpireHolds()
			a.pruneSeen()
		}
	}
}

// maxRunLimitMillis is MaxRunLimit in milliseconds.
const maxRunLimitMillis = uint64(MaxRunLimit / time.Millisecond)

// maxRunFromMillis turns a requested maximum run time in milliseconds into a
// duration, refusing 0 and anything over MaxRunLimit. The range is checked
// BEFORE converting: a huge number converted first would wrap around and
// could come out small enough to pass.
func maxRunFromMillis(ms uint64) (time.Duration, bool) {
	if ms == 0 || ms > maxRunLimitMillis {
		return 0, false
	}
	return time.Duration(ms) * time.Millisecond, true
}

// fresh reports whether a signed message's time is within MaxSkew.
func (a *API) fresh(at time.Time) bool {
	d := a.now().Sub(at)
	return d <= a.skew() && d >= -a.skew()
}

var accountRE = regexp.MustCompile(`^[0-9a-f]{64}$`)

func (a *API) handleOwner(w http.ResponseWriter, r *http.Request) {
	var c paidjobs.OwnerClaim
	if !decode(w, r, &c) {
		return
	}
	if c.Platform != a.cfg.Platform {
		writeErr(w, http.StatusBadRequest, "claim is for a different platform")
		return
	}
	if !noderelay.ValidNodeID(identity.NodeID(c.NodeID)) || !accountRE.MatchString(c.Account) {
		writeErr(w, http.StatusBadRequest, "node_id must be a lowercase UUID and account a 64-character lowercase hex account ID")
		return
	}
	if !a.fresh(c.IssuedAt) {
		writeErr(w, http.StatusBadRequest, "issued_at is too far from the server's clock")
		return
	}
	nodePub, ok := a.cfg.NodeKey(c.NodeID)
	if !ok {
		writeErr(w, http.StatusNotFound, "this computer is not enrolled with this Cloudy")
		return
	}
	if !c.Verify(nodePub) {
		writeErr(w, http.StatusUnauthorized, "claim is not signed by this computer's key")
		return
	}
	if _, ok := a.cfg.AccountKey(c.Account); !ok {
		writeErr(w, http.StatusNotFound, "account is not a registered member")
		return
	}
	a.mu.Lock()
	prev, had := a.owners[c.NodeID]
	if had && !c.IssuedAt.After(prev.issuedAt) {
		a.mu.Unlock()
		writeErr(w, http.StatusConflict, "a newer owner claim for this computer was already accepted")
		return
	}
	a.owners[c.NodeID] = owner{account: c.Account, issuedAt: c.IssuedAt}
	if had && prev.account != c.Account {
		// The old owner's prices no longer apply to this computer. Done under
		// a.mu, which offers also take, so a new owner's offer cannot land
		// in between and be removed.
		a.cfg.Service.RemoveOffer(c.NodeID)
	}
	a.mu.Unlock()
	writeJSON(w, http.StatusOK, map[string]string{"node_id": c.NodeID, "account": c.Account})
}

type offerView struct {
	NodeID     string `json:"node_id"`
	Producer   string `json:"producer"`
	Rate       string `json:"rate"`
	DrawMilliW uint64 `json:"draw_milliw"`
	Margin     int64  `json:"margin"`
	HourPrice  string `json:"price_per_hour"` // exact
}

func viewOffer(o paidjobs.Offer) offerView {
	v := offerView{NodeID: o.NodeID, Producer: o.Producer, Rate: o.Terms.Rate.String(), DrawMilliW: o.Terms.DrawMilliW, Margin: int64(o.Terms.Margin)}
	if hour, err := pricing.ComputeAmount(o.Terms, big.NewInt(int64(time.Hour/time.Millisecond))); err == nil {
		v.HourPrice = hour.RatString()
	}
	return v
}

func (a *API) handleOffer(w http.ResponseWriter, r *http.Request) {
	var o paidjobs.SignedOffer
	if !decode(w, r, &o) {
		return
	}
	if o.Platform != a.cfg.Platform {
		writeErr(w, http.StatusBadRequest, "offer is for a different platform")
		return
	}
	if !a.fresh(o.IssuedAt) {
		writeErr(w, http.StatusBadRequest, "issued_at is too far from the server's clock")
		return
	}
	pub, ok := a.cfg.AccountKey(o.Producer)
	if !ok {
		writeErr(w, http.StatusNotFound, "producer is not a registered member")
		return
	}
	if !o.Verify(pub) {
		writeErr(w, http.StatusUnauthorized, "offer is not signed by the producer's key")
		return
	}
	rate, err := pricing.ParseRate(o.Rate)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "rate must be a plain decimal such as 0.12")
		return
	}
	offer := paidjobs.Offer{NodeID: o.NodeID, Producer: o.Producer,
		Terms: pricing.ComputeTerms{Rate: rate, DrawMilliW: o.DrawMilliW, Margin: pricing.Margin(o.Margin)}}

	a.mu.Lock()
	defer a.mu.Unlock()
	if own, ok := a.owners[o.NodeID]; !ok || own.account != o.Producer {
		writeErr(w, http.StatusForbidden, "this computer has not named this producer as its owner (cloudy-agent -claim-owner)")
		return
	}
	if last, ok := a.offerAt[o.NodeID]; ok && !o.IssuedAt.After(last) {
		writeErr(w, http.StatusConflict, "a newer offer for this computer was already accepted")
		return
	}
	if err := a.cfg.Service.SetOffer(offer); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	a.offerAt[o.NodeID] = o.IssuedAt
	writeJSON(w, http.StatusOK, viewOffer(offer))
}

func (a *API) handleGetOffer(w http.ResponseWriter, r *http.Request) {
	o, ok := a.cfg.Service.OfferFor(r.PathValue("node"))
	if !ok {
		writeErr(w, http.StatusNotFound, "this computer has no offer")
		return
	}
	writeJSON(w, http.StatusOK, viewOffer(o))
}

func (a *API) handleEstimate(w http.ResponseWriter, r *http.Request) {
	node := r.URL.Query().Get("node_id")
	ms, err := strconv.ParseUint(r.URL.Query().Get("max_run_ms"), 10, 64)
	maxRun, ok := maxRunFromMillis(ms)
	if err != nil || !ok {
		writeErr(w, http.StatusBadRequest, "max_run_ms must be a whole number of milliseconds, 1 to 24 hours")
		return
	}
	amt, err := a.cfg.Service.Estimate(node, maxRun)
	if errors.Is(err, paidjobs.ErrNoOffer) {
		writeErr(w, http.StatusNotFound, "this computer has no offer")
		return
	}
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"node_id": node, "max_run_ms": ms, "amount": amt.RatString(), "test_money": true})
}

// jobView is a paid job as members see it. Amounts are exact fractions
// ("3/5000"); approximate decimals are given beside them.
type jobView struct {
	JobID      string `json:"job_id"`
	State      string `json:"state"`
	Reason     string `json:"reason,omitempty"`
	Buyer      string `json:"buyer"`
	Producer   string `json:"producer"`
	NodeID     string `json:"node_id"`
	MaxRunMs   int64  `json:"max_run_ms"`
	OrderedAt  string `json:"ordered_at"`
	HandedAt   string `json:"handed_at,omitempty"`
	Millis     uint64 `json:"paid_ms"`
	Held       string `json:"held"`
	Owed       string `json:"owed,omitempty"`
	Paid       string `json:"paid,omitempty"`
	Returned   string `json:"returned,omitempty"`
	HeldApprox string `json:"held_approx"`
	PaidApprox string `json:"paid_approx,omitempty"`
	TestMoney  bool   `json:"test_money"`
}

func ratOrEmpty(r *big.Rat) string {
	if r == nil {
		return ""
	}
	return r.RatString()
}

func approx(r *big.Rat) string {
	if r == nil {
		return ""
	}
	return r.FloatString(6)
}

func viewJob(j *paidjobs.Job) jobView {
	v := jobView{JobID: j.JobID, State: string(j.State), Reason: j.Reason, Buyer: j.Buyer, Producer: j.Producer,
		NodeID: j.NodeID, MaxRunMs: j.MaxRun.Milliseconds(), OrderedAt: j.OrderedAt.UTC().Format(time.RFC3339Nano),
		Millis: j.Millis, Held: ratOrEmpty(j.Held), Owed: ratOrEmpty(j.Owed), Paid: ratOrEmpty(j.Paid),
		Returned: ratOrEmpty(j.Returned), HeldApprox: approx(j.Held), PaidApprox: approx(j.Paid), TestMoney: true}
	if !j.HandedAt.IsZero() {
		v.HandedAt = j.HandedAt.UTC().Format(time.RFC3339Nano)
	}
	return v
}

func (a *API) handleOrder(w http.ResponseWriter, r *http.Request) {
	var o paidjobs.SignedOrder
	if !decode(w, r, &o) {
		return
	}
	if o.Platform != a.cfg.Platform {
		writeErr(w, http.StatusBadRequest, "order is for a different platform")
		return
	}
	if !a.fresh(o.IssuedAt) {
		writeErr(w, http.StatusBadRequest, "issued_at is too far from the server's clock")
		return
	}
	maxRun, ok := maxRunFromMillis(o.MaxRunMillis)
	if !ok {
		writeErr(w, http.StatusBadRequest, "max_run_ms must be 1 millisecond to 24 hours")
		return
	}
	const maxInt32 = 1<<31 - 1
	if o.CPUCores < 0 || o.RAMMB < 0 || o.StorageGB < 0 || o.CPUCores > maxInt32 || o.RAMMB > maxInt32 || o.StorageGB > maxInt32 {
		writeErr(w, http.StatusBadRequest, "cpu_cores, ram_mb and storage_gb must be non-negative")
		return
	}
	pub, ok := a.cfg.AccountKey(o.Buyer)
	if !ok {
		writeErr(w, http.StatusNotFound, "buyer is not a registered member")
		return
	}
	if !o.Verify(pub) {
		writeErr(w, http.StatusUnauthorized, "order is not signed by the buyer's key")
		return
	}
	// The same signed order is accepted once. Go's ed25519 refuses
	// non-canonical signatures, so one order has one signature.
	key := sha256.Sum256(o.Sig)
	a.mu.Lock()
	if _, dup := a.seenSigs[key]; dup {
		a.mu.Unlock()
		writeErr(w, http.StatusConflict, "this order was already received")
		return
	}
	a.seenSigs[key] = o.IssuedAt
	a.mu.Unlock()

	maxAmount, ok := parseAmount(o.MaxAmount)
	if !ok {
		a.mu.Lock()
		delete(a.seenSigs, key)
		a.mu.Unlock()
		writeErr(w, http.StatusBadRequest, "max_amount must be the most you accept to pay, exact: a decimal such as 0.0006 or a fraction such as 3/5000 (from GET /paid/estimate)")
		return
	}
	j, err := a.cfg.Service.PlaceOrder(r.Context(), paidjobs.Order{Buyer: o.Buyer, MaxRun: maxRun, MaxAmount: maxAmount, Work: paidjobs.PlaceRequest{
		NodeID: o.NodeID, WorkloadType: o.WorkloadType, ContainerImage: o.ContainerImage,
		CPUCores: int(o.CPUCores), RAMMB: int(o.RAMMB), StorageGB: int(o.StorageGB), GPURequired: o.GPURequired}})
	switch {
	case err == nil:
		writeJSON(w, http.StatusCreated, viewJob(j))
	case errors.Is(err, paidjobs.ErrPlacementUnknown):
		// Accepted: the money is held and Cloudy keeps trying.
		writeJSON(w, http.StatusAccepted, viewJob(j))
	case errors.Is(err, paidjobs.ErrPlaceRefused), errors.Is(err, paidjobs.ErrPlaceCanceled):
		writeJSON(w, http.StatusConflict, map[string]any{"error": err.Error(), "job": viewJob(j)})
	case errors.Is(err, paidjobs.ErrNoOffer):
		writeErr(w, http.StatusNotFound, "this computer has no offer")
	case errors.Is(err, paidjobs.ErrPriceAbove):
		writeErr(w, http.StatusConflict, "the price is now higher than the most you accepted; get a new estimate and order again")
	case errors.Is(err, paidjobs.ErrOwnComputer):
		writeErr(w, http.StatusConflict, "a member cannot order a job on their own computer")
	case errors.Is(err, paidjobs.ErrBadOrder):
		writeErr(w, http.StatusBadRequest, err.Error())
	case errors.Is(err, escrow.ErrInsufficientFunds):
		writeErr(w, http.StatusConflict, "not enough test money for this job's maximum run time")
	default:
		writeErr(w, http.StatusInternalServerError, "could not place the order")
	}
}

func (a *API) handleGetJob(w http.ResponseWriter, r *http.Request) {
	j, ok := a.cfg.Service.Job(r.PathValue("id"))
	if !ok {
		writeErr(w, http.StatusNotFound, "no such paid job")
		return
	}
	writeJSON(w, http.StatusOK, viewJob(j))
}

func (a *API) handleAccount(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !accountRE.MatchString(id) {
		writeErr(w, http.StatusBadRequest, "id must be a 64-character lowercase hex account ID")
		return
	}
	bal := a.cfg.Escrow.Balance(id)
	writeJSON(w, http.StatusOK, map[string]any{"account": id, "available": bal.RatString(), "available_approx": approx(bal), "test_money": true})
}

var decimalRE = regexp.MustCompile(`^[0-9]{1,9}(\.[0-9]{1,6})?$`)

// amountRE is an exact amount as a plain decimal or a fraction, with bounded
// length: no signs, no exponents (big.Rat would accept "1e999999999" and try
// to build it), no zero denominator.
var amountRE = regexp.MustCompile(`^([0-9]{1,30}(\.[0-9]{1,30})?|[0-9]{1,40}/[1-9][0-9]{0,39})$`)

// parseAmount reads an exact amount such as "0.0006" or "3/5000".
func parseAmount(s string) (*big.Rat, bool) {
	if !amountRE.MatchString(s) {
		return nil, false
	}
	return new(big.Rat).SetString(s)
}

type testMoneyRequest struct {
	Account string `json:"account"`
	Amount  string `json:"amount"` // plain decimal, e.g. "5.00"
}

func (a *API) handleTestMoney(w http.ResponseWriter, r *http.Request) {
	var req testMoneyRequest
	if !decode(w, r, &req) {
		return
	}
	if !accountRE.MatchString(req.Account) || !decimalRE.MatchString(req.Amount) {
		writeErr(w, http.StatusBadRequest, "account must be a hex account ID and amount a plain decimal such as 5.00")
		return
	}
	if _, ok := a.cfg.AccountKey(req.Account); !ok {
		writeErr(w, http.StatusNotFound, "account is not a registered member")
		return
	}
	amt, _ := new(big.Rat).SetString(req.Amount)
	if err := a.cfg.Escrow.SeedTestBalance(req.Account, amt); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	bal := a.cfg.Escrow.Balance(req.Account)
	writeJSON(w, http.StatusOK, map[string]any{"account": req.Account, "available": bal.RatString(), "test_money": true})
}

// pruneSeen forgets orders too old to pass the freshness check again.
func (a *API) pruneSeen() {
	cut := a.now().Add(-2 * a.skew())
	a.mu.Lock()
	defer a.mu.Unlock()
	for k, at := range a.seenSigs {
		if at.Before(cut) {
			delete(a.seenSigs, k)
		}
	}
}

func decode(w http.ResponseWriter, r *http.Request, v any) bool {
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil || dec.More() {
		writeErr(w, http.StatusBadRequest, "invalid JSON body: one object with only the documented fields")
		return false
	}
	return true
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}
