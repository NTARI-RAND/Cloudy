// Package paidjobs runs a paid compute job inside one Cloudy network, as
// decisions 0002 and 0003 describe:
//
//  1. A producer offers one of their computers at their stated prices
//     (SetOffer). Prices stay in Cloudy and never go to the coordinator.
//  2. A buyer orders a job on that computer with a maximum run time. Cloudy
//     prices the maximum, holds that amount from the buyer in escrow, chooses
//     the job's ID, records the job, and asks the coordinator to place it
//     under that ID (PlaceOrder).
//  3. The computer runs the job and sends its signed report through Cloudy's
//     relay. Cloudy bounds the stated run time by what it saw itself, measures
//     it in milliseconds, prices it exactly, pays the producer from the hold
//     and returns the rest (OnReport).
//
// Every hold closes: by a report, by a decline, by a clear refusal from the
// coordinator, or by its time limit (ExpireHolds).
//
// The buyer never pays more than the hold: a job that runs longer than its
// maximum is paid at the maximum. Run time is NOT taken as sent: decision
// 0002 leaves only the electricity rate and the power draw unchecked. The
// start counts from no earlier than the job was placed and the relay first
// handed it to the computer; the finish counts to no later than the report
// reached the relay. A report that finishes before it starts counts as zero.
//
// Pilot policy, open to change: a job that fails (non-zero exit) is not
// charged, and a declined or expired job returns the whole hold. Free failed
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
	errEmptyOffer       = errors.New("paidjobs: offer needs a computer and a producer")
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

// RefusedError is a clear refusal from the coordinator (a 4xx answer): the
// job was not placed. Any other Placer error means the result is unknown.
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
}

// State is where a job is in its life.
type State string

// Job states.
const (
	StatePlacing  State = "placing"  // held; the coordinator's answer is not known yet
	StatePlaced   State = "placed"   // held; placed and running or waiting to run
	StateSettled  State = "settled"  // reported; producer paid, rest returned
	StateRefunded State = "refunded" // whole hold returned (see Job.Reason)
)

// Reasons a hold was returned in full.
const (
	ReasonFailed   = "job failed (non-zero exit)"
	ReasonDeclined = "computer declined the job"
	ReasonRefused  = "coordinator refused the job"
	ReasonExpired  = "no report before the hold's time limit"
)

// Job is one paid job and what it cost.
type Job struct {
	JobID    string // chosen by Cloudy, sent to the coordinator; also the escrow hold's key
	Buyer    string
	Producer string
	NodeID   string
	Work     PlaceRequest
	Terms    pricing.ComputeTerms // the offer as it stood when ordered
	MaxRun   time.Duration
	PlacedAt time.Time // when Cloudy recorded the order; no run time counts before it
	Deadline time.Time // the hold closes, in full to the buyer, if no report by then
	Held     *big.Rat
	State    State
	Reason   string // why a hold was returned in full
	Millis   uint64
	Owed     *big.Rat // exact price of the bounded run time
	Paid     *big.Rat // what the producer received (Owed, capped at Held)
	Returned *big.Rat // what went back to the buyer
}

// DefaultHoldGrace is how long past the maximum run time a hold waits for a
// report before it closes.
const DefaultHoldGrace = time.Hour

// Service holds offers and jobs. It is working state, not a record: offers
// are replaced and jobs move through states. The zero value is not usable;
// call NewService.
type Service struct {
	// Now is the clock; nil means time.Now.
	Now func() time.Time
	// HoldGrace is added to an order's maximum run time to give its hold's
	// time limit; zero means DefaultHoldGrace.
	HoldGrace time.Duration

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

// SetOffer records or replaces a producer's offer for a computer. A new
// offer applies to later orders only; jobs already ordered keep their terms.
//
// GAP, must close before wiring to the member API: nothing here checks that
// the computer belongs to that producer, so the caller must, or one member
// could redirect the pay for another member's computer.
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
// "placing" with its hold open (ErrPlacementUnknown) until RetryPlacing
// learns the result or ExpireHolds closes it.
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
	jobID, err := newJobID()
	if err != nil {
		return nil, err
	}
	if err := b.escrow.Hold(jobID, ord.Buyer, held); err != nil {
		return nil, err
	}
	now := b.now()
	j := &Job{JobID: jobID, Buyer: ord.Buyer, Producer: o.Producer, NodeID: o.NodeID, Work: ord.Work,
		Terms: o.Terms, MaxRun: ord.MaxRun, PlacedAt: now, Deadline: now.Add(ord.MaxRun + b.grace()),
		Held: held, State: StatePlacing}
	b.mu.Lock()
	b.jobs[jobID] = j
	b.mu.Unlock()

	return b.tryPlace(context.WithoutCancel(ctx), j)
}

// tryPlace asks the coordinator once and applies the answer.
func (b *Service) tryPlace(ctx context.Context, j *Job) (*Job, error) {
	err := b.place(ctx, j.JobID, j.Work)
	b.mu.Lock()
	defer b.mu.Unlock()
	if j.State != StatePlacing {
		return j.copy(), nil // a report, decline or expiry already closed or moved it
	}
	var refused *RefusedError
	switch {
	case err == nil:
		j.State = StatePlaced
		return j.copy(), nil
	case errors.As(err, &refused):
		if cerr := b.refundLocked(j, ReasonRefused); cerr != nil {
			return j.copy(), fmt.Errorf("%w: %v (and returning the hold failed: %v)", ErrPlaceRefused, err, cerr)
		}
		return j.copy(), fmt.Errorf("%w: %v", ErrPlaceRefused, err)
	default:
		return j.copy(), fmt.Errorf("%w: %v", ErrPlacementUnknown, err)
	}
}

// RetryPlacing asks the coordinator again about every job whose placement is
// still unknown. The same job ID is sent, so a job the coordinator already
// placed is found, not placed twice. Run it periodically.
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
		_, _ = b.tryPlace(ctx, j)
	}
}

// ExpireHolds closes, in full to the buyer, every open hold past its time
// limit with no report: the computer went offline before running the job,
// stopped while running it, or the coordinator never confirmed it. It returns
// how many holds it closed. Run it periodically.
//
// GAP: the coordinator has no cancel for an operator job, so a job whose hold
// expired may still run later, unpaid. Named in CONFORMANCE.md.
func (b *Service) ExpireHolds() int {
	now := b.now()
	b.mu.Lock()
	defer b.mu.Unlock()
	n := 0
	for _, j := range b.jobs {
		if (j.State == StatePlacing || j.State == StatePlaced) && now.After(j.Deadline) {
			if b.refundLocked(j, ReasonExpired) == nil {
				n++
			}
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
// has verified and the coordinator accepted, bounded by the times the relay
// saw. A report for an unknown job (not a paid job) or a closed one is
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
	start, finish := boundRun(rep.StartedAt, rep.FinishedAt, j.PlacedAt, obs.FirstHanded, obs.Received)
	var ms uint64
	if finish.After(start) {
		var err error
		if ms, err = pricing.ComputeMillis(start, finish); err != nil {
			return err
		}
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

// boundRun limits a node's stated run to what Cloudy saw: the start no
// earlier than placement and the relay's first hand-off (when known), the
// finish no later than the report's arrival (when known).
func boundRun(start, finish, placedAt, firstHanded, received time.Time) (time.Time, time.Time) {
	if start.Before(placedAt) {
		start = placedAt
	}
	if !firstHanded.IsZero() && start.Before(firstHanded) {
		start = firstHanded
	}
	if !received.IsZero() && finish.After(received) {
		finish = received
	}
	return start, finish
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

// Hooks returns functions with the relay's hook shapes (noderelay.Relay
// OnReport and OnDecline), passing any settlement error to onErr.
func (b *Service) Hooks(onErr func(error)) (func(context.Context, noderelay.ObservedReport), func(context.Context, employment.Decline)) {
	report := func(ctx context.Context, obs noderelay.ObservedReport) {
		if err := b.OnReport(ctx, obs); err != nil && onErr != nil {
			onErr(fmt.Errorf("settle job %s: %w", obs.Report.JobID, err))
		}
	}
	decline := func(ctx context.Context, d employment.Decline) {
		if err := b.OnDecline(ctx, d); err != nil && onErr != nil {
			onErr(fmt.Errorf("decline job %s: %w", d.JobID, err))
		}
	}
	return report, decline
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
