// Package paidjobs runs a paid compute job inside one Cloudy network, as
// decisions 0002 and 0003 describe:
//
//  1. A producer offers one of their computers at their stated prices
//     (SetOffer). Prices stay in Cloudy and never go to the coordinator.
//  2. A buyer orders a job on that computer with a maximum run time. Cloudy
//     prices the maximum, holds that amount from the buyer in escrow, chooses
//     the job's ID, records the job, and asks the coordinator to place it
//     under that ID (PlaceOrder).
//  3. Cloudy's relay asks before it hands the job to the computer
//     (ClaimHandOff). The first hand-off proves the coordinator saved the job
//     and starts its run-time clock; a canceled job is never handed out.
//  4. The computer runs the job and sends its signed report through the
//     relay. Cloudy pays for the shorter of the run length the computer states
//     and the one Cloudy saw, measured in milliseconds and priced exactly; the
//     producer is paid from the hold and the rest returned (OnReport).
//
// Placement has two outcomes and no third: placed (the coordinator answered
// 200 or 201, or the relay handed the job out) or canceled (refused on the
// first attempt, or MaxPlaceAttempts attempts failed, or the job was not
// handed out within HandOffLimit). A canceled job's hold is returned, and the
// cancel holds inside Cloudy, since the coordinator has no cancel for these
// jobs: from that moment the relay never hands the job out. Cancel and
// hand-off take the same lock, so a job is never both.
//
// Every hold closes: by a report, a decline, a cancel, or, once handed out,
// the hand-off time plus the maximum run time plus HoldGrace (ExpireHolds).
//
// The buyer never pays more than the hold: a job that runs longer than its
// maximum is paid at the maximum. Run time is NOT taken as sent: decision
// 0002 leaves only the electricity rate and the power draw unchecked. Two
// lengths are compared, each from one clock so a computer's wrong clock does
// not change the pay: the stated finish minus the stated start (the
// computer's clock), and the report's arrival minus the hand-off, or the
// order if there was no hand-off (Cloudy's clock). The shorter is paid; a
// negative length counts as zero. A computer can still hold its report back
// and state a late finish, up to the hold; Cloudy cannot see that (named in
// CONFORMANCE.md).
//
// Pilot policy, open to change: a job that fails (non-zero exit) is not
// charged, and a declined, canceled or expired job returns the whole hold. Free failed
// jobs suit a pilot that runs fixed, allowlisted images; once buyers choose
// what a job runs, a job could do its work and then fail on purpose, and this
// policy must be revisited.
//
// Money here is the escrow package's test money (see its STAND-IN note). The
// package never touches member credit.
package paidjobs

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"math/big"
	"sync"
	"time"

	"github.com/NTARI-RAND/sohocloud-protocol/employment"
	"github.com/NTARI-RAND/sohocloud-protocol/identity"

	"github.com/NTARI-RAND/Cloudy/internal/escrow"
	"github.com/NTARI-RAND/Cloudy/internal/noderelay"
	"github.com/NTARI-RAND/Cloudy/internal/pricing"
)

// Errors returned by the service.
var (
	ErrNoOffer     = errors.New("paidjobs: this computer has no offer")
	ErrOwnComputer = errors.New("paidjobs: a buyer cannot order a job on their own computer")
	ErrBadOrder    = errors.New("paidjobs: invalid order")
	ErrWrongNode   = errors.New("paidjobs: message is from a different computer than the job's")
	// ErrPlaceRefused: the coordinator clearly refused the job; the hold was returned.
	ErrPlaceRefused = errors.New("paidjobs: the coordinator refused the job")
	// ErrPlacementUnknown: the coordinator's answer was unclear (timeout,
	// lost connection, malformed reply). The hold stays open and the job
	// stays "placing" until RetryPlacing learns the result or the hold expires.
	ErrPlacementUnknown = errors.New("paidjobs: placement result unknown; the hold stays open")
	// ErrPlaceCanceled: MaxPlaceAttempts attempts failed; the job was
	// canceled inside Cloudy and the hold returned.
	ErrPlaceCanceled = errors.New("paidjobs: placement failed too many times; the job was canceled")
	// ErrPriceAbove: the hold for this order is more than the most the buyer
	// accepted (the price went up since they saw it). Nothing was held.
	ErrPriceAbove = errors.New("paidjobs: the price is higher than the buyer accepted")
	errEmptyOffer = errors.New("paidjobs: offer needs a computer and a producer")
)

// Offer is a producer's computer and the prices they state for it.
type Offer struct {
	NodeID   string
	Producer string // the producer's Cloudy account
	Terms    pricing.ComputeTerms
}

// PlaceRequest is what Cloudy asks the coordinator to run: the computer and
// the work, no buyer and no price (SoHoLINK POST /operators/jobs).
type PlaceRequest struct {
	NodeID         string
	WorkloadType   string
	ContainerImage string
	CPUCores       int
	RAMMB          int
	StorageGB      int
	GPURequired    bool
}

// RefusedError is a refusal from the coordinator (a 4xx answer). On the first
// attempt it means the job was not placed. On a retry it does not: the
// coordinator may have saved the job and then lost the answer, and a later
// refusal (e.g. the computer has not listed itself again yet) says nothing
// about that saved job. Any other Placer error means the result is unknown.
type RefusedError struct {
	Status int
	Reason string
}

func (e *RefusedError) Error() string {
	return fmt.Sprintf("coordinator refused the job: status %d: %s", e.Status, e.Reason)
}

// Placer asks the coordinator to place a job under jobID. Repeating the same
// call with the same jobID must find the same job, not place a second one.
// A *RefusedError means "not placed"; any other error means "unknown".
type Placer func(ctx context.Context, jobID string, req PlaceRequest) error

// Order is a buyer's request for a job on a producer's computer.
type Order struct {
	Buyer  string
	Work   PlaceRequest
	MaxRun time.Duration // the buyer pays for at most this much run time
	// MaxAmount is the most the buyer agreed to have held: the price they
	// saw for MaxRun. If the producer's price went up since, the order is
	// refused (ErrPriceAbove) and nothing is held (decision 0003: buyers see
	// the price before they buy). Required.
	MaxAmount *big.Rat
}

// State is where a job is in its life.
type State string

// Job states.
const (
	StatePlacing  State = "placing"  // held; the coordinator's answer is not known yet
	StatePlaced   State = "placed"   // held; placed (2xx or handed out), running or waiting to run
	StateSettled  State = "settled"  // reported; producer paid, rest returned
	StateRefunded State = "refunded" // whole hold returned (see Job.Reason)
)

// Reasons a hold was returned in full.
const (
	ReasonFailed       = "job failed (non-zero exit)"
	ReasonDeclined     = "computer declined the job"
	ReasonRefused      = "coordinator refused the job"
	ReasonCanceled     = "placement failed too many times; canceled"
	ReasonNotHandedOut = "not handed to the computer in time; canceled"
	ReasonExpired      = "no report before the hold's time limit"
)

// Job is one paid job and what it cost.
type Job struct {
	JobID     string // chosen by Cloudy, sent to the coordinator; also the escrow hold's key
	Buyer     string
	Producer  string
	NodeID    string
	Work      PlaceRequest
	Terms     pricing.ComputeTerms // the offer as it stood when ordered
	MaxRun    time.Duration
	OrderedAt time.Time // when Cloudy recorded the order
	HandedAt  time.Time // when the relay first handed the job to the computer; zero until then
	Attempts  int       // placement attempts that did not answer "placed"
	Held      *big.Rat
	State     State
	Reason    string // why a hold was returned in full
	Millis    uint64
	Owed      *big.Rat // exact price of the paid run length
	Paid      *big.Rat // what the producer received (Owed, capped at Held)
	Returned  *big.Rat // what went back to the buyer
}

// Defaults for the Service settings.
const (
	// DefaultHoldGrace is how long past hand-off plus the maximum run time a
	// hold waits for a report before it closes.
	DefaultHoldGrace = time.Hour
	// DefaultHandOffLimit is how long after the order a job may wait to be
	// handed to its computer before Cloudy cancels it.
	DefaultHandOffLimit = time.Hour
	// DefaultMaxPlaceAttempts is how many placement attempts may fail (an
	// unclear answer, or any refusal on a retry) before Cloudy cancels.
	DefaultMaxPlaceAttempts = 5
)

// Service holds offers and jobs. It is working state, not a record: offers
// are replaced and jobs move through states. The zero value is not usable;
// call NewService.
type Service struct {
	// Now is the clock; nil means time.Now.
	Now func() time.Time
	// HoldGrace: a handed-out job's hold closes at hand-off + maximum run
	// time + HoldGrace if no report came. Zero means DefaultHoldGrace.
	HoldGrace time.Duration
	// HandOffLimit: a job not handed to its computer within this long after
	// the order is canceled. Zero means DefaultHandOffLimit.
	HandOffLimit time.Duration
	// MaxPlaceAttempts: after this many failed placement attempts the job is
	// canceled. Zero means DefaultMaxPlaceAttempts.
	MaxPlaceAttempts int

	mu     sync.Mutex
	offers map[string]Offer // by node ID
	jobs   map[string]*Job  // by job ID
	escrow *escrow.Escrow
	place  Placer
}

// NewService returns a service that holds payments in esc and places jobs with place.
func NewService(esc *escrow.Escrow, place Placer) *Service {
	return &Service{offers: map[string]Offer{}, jobs: map[string]*Job{}, escrow: esc, place: place}
}

func (b *Service) now() time.Time {
	if b.Now != nil {
		return b.Now()
	}
	return time.Now()
}

func (b *Service) grace() time.Duration {
	if b.HoldGrace > 0 {
		return b.HoldGrace
	}
	return DefaultHoldGrace
}

func (b *Service) handOffLimit() time.Duration {
	if b.HandOffLimit > 0 {
		return b.HandOffLimit
	}
	return DefaultHandOffLimit
}

func (b *Service) maxAttempts() int {
	if b.MaxPlaceAttempts > 0 {
		return b.MaxPlaceAttempts
	}
	return DefaultMaxPlaceAttempts
}

// SetOffer records or replaces a producer's offer for a computer. A new
// offer applies to later orders only; jobs already ordered keep their terms.
//
// SetOffer does not itself check that the computer belongs to the producer;
// its caller must, or one member could redirect the pay for another member's
// computer. The member API (internal/paidapi) accepts an offer only from the
// account the computer itself named in a signed OwnerClaim.
func (b *Service) SetOffer(o Offer) error {
	if o.NodeID == "" || o.Producer == "" {
		return errEmptyOffer
	}
	if _, err := pricing.ComputeAmount(o.Terms, big.NewInt(0)); err != nil {
		return err
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	b.offers[o.NodeID] = o
	return nil
}

// RemoveOffer withdraws a computer's offer, e.g. when the computer names a
// new owner. Jobs already ordered keep their producer and terms.
func (b *Service) RemoveOffer(nodeID string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	delete(b.offers, nodeID)
}

// OfferFor returns a computer's current offer.
func (b *Service) OfferFor(nodeID string) (Offer, bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	o, ok := b.offers[nodeID]
	return o, ok
}

// Estimate returns the exact price of maxRun on a computer at its current offer.
func (b *Service) Estimate(nodeID string, maxRun time.Duration) (*big.Rat, error) {
	b.mu.Lock()
	o, ok := b.offers[nodeID]
	b.mu.Unlock()
	if !ok {
		return nil, ErrNoOffer
	}
	return estimate(o.Terms, maxRun)
}

func estimate(t pricing.ComputeTerms, maxRun time.Duration) (*big.Rat, error) {
	if maxRun <= 0 {
		return nil, fmt.Errorf("%w: maximum run time must be positive", ErrBadOrder)
	}
	ms, err := pricing.ComputeMillis(time.Time{}, time.Time{}.Add(maxRun))
	if err != nil {
		return nil, err
	}
	return pricing.ComputeAmount(t, new(big.Int).SetUint64(ms))
}

// newJobID returns a random version-4 UUID in lowercase canonical form, the
// form SoHoLINK accepts for a job ID.
func newJobID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16]), nil
}

// PlaceOrder prices the order's maximum run time, holds it from the buyer,
// records the job under a Cloudy-chosen ID, and asks the coordinator to place
// it. The job is recorded before the coordinator is asked, so a report can
// never arrive for a job Cloudy does not know.
//
// The coordinator call runs on a context the caller cannot cancel: a buyer
// who disconnects mid-call does not decide the outcome. On a clear refusal
// the hold is returned (ErrPlaceRefused). On an unclear answer the job stays
// "placing" with its hold open (ErrPlacementUnknown) until a retry or a
// hand-off shows it placed, or it is canceled.
func (b *Service) PlaceOrder(ctx context.Context, ord Order) (*Job, error) {
	if ord.Buyer == "" {
		return nil, fmt.Errorf("%w: buyer is required", ErrBadOrder)
	}
	b.mu.Lock()
	o, ok := b.offers[ord.Work.NodeID]
	b.mu.Unlock()
	if !ok {
		return nil, ErrNoOffer
	}
	if o.Producer == ord.Buyer {
		return nil, ErrOwnComputer
	}
	held, err := estimate(o.Terms, ord.MaxRun)
	if err != nil {
		return nil, err
	}
	if ord.MaxAmount == nil || ord.MaxAmount.Sign() < 0 {
		return nil, fmt.Errorf("%w: the most the buyer accepts is required", ErrBadOrder)
	}
	if held.Cmp(ord.MaxAmount) > 0 {
		return nil, fmt.Errorf("%w: %s is more than the %s the buyer accepted", ErrPriceAbove, held.RatString(), ord.MaxAmount.RatString())
	}
	jobID, err := newJobID()
	if err != nil {
		return nil, err
	}
	if err := b.escrow.Hold(jobID, ord.Buyer, held); err != nil {
		return nil, err
	}
	now := b.now()
	j := &Job{JobID: jobID, Buyer: ord.Buyer, Producer: o.Producer, NodeID: o.NodeID, Work: ord.Work,
		Terms: o.Terms, MaxRun: ord.MaxRun, OrderedAt: now, Held: held, State: StatePlacing}
	b.mu.Lock()
	b.jobs[jobID] = j
	b.mu.Unlock()

	return b.tryPlace(context.WithoutCancel(ctx), j, true)
}

// tryPlace asks the coordinator once and applies the answer. Only a 2xx moves
// the job to placed. A refusal on the first attempt cancels it; on a retry
// it is a failed attempt like an unclear answer, and the job is canceled
// only when MaxPlaceAttempts attempts have failed. The cancel happens under
// b.mu and only while the job is still "placing", which means it has not
// been handed out (ClaimHandOff moves it to placed under the same lock).
func (b *Service) tryPlace(ctx context.Context, j *Job, first bool) (*Job, error) {
	err := b.place(ctx, j.JobID, j.Work)
	b.mu.Lock()
	defer b.mu.Unlock()
	if j.State != StatePlacing {
		return j.copy(), nil // a hand-off, report, decline or cancel already moved or closed it
	}
	var refused *RefusedError
	switch {
	case err == nil:
		j.State = StatePlaced
		return j.copy(), nil
	case first && errors.As(err, &refused):
		if cerr := b.refundLocked(j, ReasonRefused); cerr != nil {
			return j.copy(), fmt.Errorf("%w: %v (and returning the hold failed: %v)", ErrPlaceRefused, err, cerr)
		}
		return j.copy(), fmt.Errorf("%w: %v", ErrPlaceRefused, err)
	}
	j.Attempts++
	if j.Attempts >= b.maxAttempts() {
		if cerr := b.refundLocked(j, ReasonCanceled); cerr != nil {
			return j.copy(), fmt.Errorf("%w: %v (and returning the hold failed: %v)", ErrPlaceCanceled, err, cerr)
		}
		return j.copy(), fmt.Errorf("%w: last attempt: %v", ErrPlaceCanceled, err)
	}
	return j.copy(), fmt.Errorf("%w: %v", ErrPlacementUnknown, err)
}

// RetryPlacing asks the coordinator again about every job whose placement is
// still unknown. The same job ID is sent, so a job the coordinator already
// saved is found, not placed twice. Run it periodically.
func (b *Service) RetryPlacing(ctx context.Context) {
	b.mu.Lock()
	var pending []*Job
	for _, j := range b.jobs {
		if j.State == StatePlacing {
			pending = append(pending, j)
		}
	}
	b.mu.Unlock()
	for _, j := range pending {
		_, _ = b.tryPlace(ctx, j, false)
	}
}

// ClaimHandOff is asked by the relay before it hands a job to a computer
// (noderelay.Relay.OnHandOff). For a job Cloudy does not know it says no:
// every job this operator places is a paid job recorded here first, and
// SoHoLINK offers an operator's computers only that operator's jobs, so an
// unknown job is one Cloudy lost (jobs live in memory; a cloudyd restart
// forgets them) or never placed, and running it would be work nobody pays
// for. For an open paid job on that computer it records the first hand-off time,
// moves a "placing" job to placed (the coordinator offered it, so it saved
// it), and says yes. For a canceled or otherwise closed paid job, or the
// wrong computer, it says no, every time: such a job never runs. The check
// and the record are one step under the same lock as every cancel.
func (b *Service) ClaimHandOff(node, jobID string, at time.Time) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	j, ok := b.jobs[jobID]
	if !ok || !open(j) || node != j.NodeID {
		return false
	}
	if j.HandedAt.IsZero() {
		j.HandedAt = at
	}
	j.State = StatePlaced
	return true
}

// deadline returns when the job's hold closes if nothing else closes it:
// the order plus HandOffLimit while it has not been handed out (it is then
// canceled), or the hand-off plus the maximum run time plus HoldGrace.
func (b *Service) deadline(j *Job) time.Time {
	if j.HandedAt.IsZero() {
		return j.OrderedAt.Add(b.handOffLimit())
	}
	return j.HandedAt.Add(j.MaxRun + b.grace())
}

// ExpireHolds closes, in full to the buyer, every open hold past its time
// limit. A job never handed out is canceled (the relay will never hand it
// out); a handed-out job with no report by hand-off + maximum run time +
// grace is closed (the computer went offline or stopped). It returns how
// many holds it closed. Run it periodically.
func (b *Service) ExpireHolds() int {
	now := b.now()
	b.mu.Lock()
	defer b.mu.Unlock()
	n := 0
	for _, j := range b.jobs {
		if !open(j) || !now.After(b.deadline(j)) {
			continue
		}
		reason := ReasonExpired
		if j.HandedAt.IsZero() {
			reason = ReasonNotHandedOut
		}
		if b.refundLocked(j, reason) == nil {
			n++
		}
	}
	return n
}

// Job returns a copy of a job by its ID.
func (b *Service) Job(jobID string) (*Job, bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	j, ok := b.jobs[jobID]
	if !ok {
		return nil, false
	}
	return j.copy(), true
}

// open reports whether a job's hold is still open.
func open(j *Job) bool { return j.State == StatePlacing || j.State == StatePlaced }

// OnReport settles a job from the computer's signed report, which the relay
// has verified and the coordinator accepted. It pays for the shorter of the
// stated run length and the length Cloudy saw (see the package comment). A report for an unknown job (not a paid job) or a closed one is
// ignored; a report from the wrong computer is refused and changes nothing.
func (b *Service) OnReport(_ context.Context, obs noderelay.ObservedReport) error {
	rep := obs.Report
	b.mu.Lock()
	defer b.mu.Unlock()
	j, ok := b.jobs[rep.JobID]
	if !ok || !open(j) {
		return nil
	}
	if string(rep.NodeID) != j.NodeID {
		return ErrWrongNode
	}
	if rep.ExitCode != 0 {
		return b.refundLocked(j, ReasonFailed)
	}
	length := paidLength(rep.StartedAt, rep.FinishedAt, j.handedAt(obs), obs.Received)
	ms, err := pricing.ComputeMillis(time.Time{}, time.Time{}.Add(length))
	if err != nil {
		return err
	}
	owed, err := pricing.ComputeAmount(j.Terms, new(big.Int).SetUint64(ms))
	if err != nil {
		return err
	}
	paid, returned, err := b.escrow.Settle(j.JobID, j.Producer, owed)
	if err != nil {
		return err
	}
	j.State, j.Millis, j.Owed, j.Paid, j.Returned = StateSettled, ms, owed, paid, returned
	return nil
}

// handedAt is when Cloudy's run-time clock starts for the job: its recorded
// hand-off, else the relay's own record, else the order.
func (j *Job) handedAt(obs noderelay.ObservedReport) time.Time {
	switch {
	case !j.HandedAt.IsZero():
		return j.HandedAt
	case !obs.FirstHanded.IsZero():
		return obs.FirstHanded
	}
	return j.OrderedAt
}

// paidLength is the shorter of the stated length (finish minus start, the
// computer's clock) and the seen length (arrival minus hand-off, Cloudy's
// clock; skipped if the arrival is unknown). Negative lengths count as zero.
func paidLength(start, finish, handed, received time.Time) time.Duration {
	length := finish.Sub(start)
	if !received.IsZero() {
		if seen := received.Sub(handed); seen < length {
			length = seen
		}
	}
	if length < 0 {
		return 0
	}
	return length
}

// OnDecline returns a paid job's whole hold when its computer declines it,
// after the relay verified the decline and the coordinator accepted it (the
// coordinator fails a declined operator job; it never moves it). Unknown or
// closed jobs are ignored; a decline from the wrong computer is refused.
func (b *Service) OnDecline(_ context.Context, d employment.Decline) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	j, ok := b.jobs[d.JobID]
	if !ok || !open(j) {
		return nil
	}
	if string(d.NodeID) != j.NodeID {
		return ErrWrongNode
	}
	return b.refundLocked(j, ReasonDeclined)
}

// Attach sets all three of the relay's paid-job hooks (OnHandOff, OnReport,
// OnDecline) at once, so none can be left out: without OnHandOff, a canceled
// job could still be handed out. Settlement errors go to onErr.
func (b *Service) Attach(r *noderelay.Relay, onErr func(error)) {
	r.OnHandOff = func(node identity.NodeID, jobID string, at time.Time) bool {
		return b.ClaimHandOff(string(node), jobID, at)
	}
	r.OnReport = func(ctx context.Context, obs noderelay.ObservedReport) {
		if err := b.OnReport(ctx, obs); err != nil && onErr != nil {
			onErr(fmt.Errorf("settle job %s: %w", obs.Report.JobID, err))
		}
	}
	r.OnDecline = func(ctx context.Context, d employment.Decline) {
		if err := b.OnDecline(ctx, d); err != nil && onErr != nil {
			onErr(fmt.Errorf("decline job %s: %w", d.JobID, err))
		}
	}
}

// refundLocked returns a job's whole hold to the buyer. b.mu must be held.
func (b *Service) refundLocked(j *Job, reason string) error {
	returned, err := b.escrow.Cancel(j.JobID)
	if err != nil {
		return err
	}
	j.State, j.Reason, j.Paid, j.Returned, j.Owed = StateRefunded, reason, new(big.Rat), returned, new(big.Rat)
	return nil
}

func (j *Job) copy() *Job {
	c := *j
	for _, p := range []**big.Rat{&c.Held, &c.Owed, &c.Paid, &c.Returned} {
		if *p != nil {
			*p = new(big.Rat).Set(*p)
		}
	}
	return &c
}
