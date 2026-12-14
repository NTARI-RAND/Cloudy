// Package paidjobs runs a paid compute job inside one Cloudy network, as
// decisions 0002 and 0003 describe:
//
//  1. A producer offers one of their computers at their stated prices
//     (SetOffer). Prices stay in Cloudy and never go to the coordinator.
//  2. A buyer orders a job on that computer with a maximum run time. Cloudy
//     prices the maximum, holds that amount from the buyer in escrow, and asks
//     the coordinator to place the job (PlaceOrder).
//  3. The computer runs the job and sends its signed report through Cloudy's
//     relay. Cloudy measures the run time in milliseconds, prices it exactly,
//     pays the producer from the hold and returns the rest (OnReport).
//
// The buyer never pays more than the hold: a job that runs longer than its
// maximum is paid at the maximum. The run time comes from the computer's own
// signed report, so, like the rate, power draw and margin, it is the
// producer's statement, unchecked by design (decision 0002).
//
// Named policy for the pilot, open to change: a job that fails (non-zero exit)
// is not charged; the whole hold goes back to the buyer. A job the computer
// declines is also returned in full: the coordinator fails a declined operator
// job instead of moving it, so the buyer can choose again (OnDecline).
//
// Money here is the escrow package's test money (see its STAND-IN note). The
// package never touches member credit.
package paidjobs

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"sync"
	"time"

	"github.com/NTARI-RAND/sohocloud-protocol/employment"

	"github.com/NTARI-RAND/Cloudy/internal/escrow"
	"github.com/NTARI-RAND/Cloudy/internal/pricing"
)

// Errors returned by the service.
var (
	ErrNoOffer      = errors.New("paidjobs: this computer has no offer")
	ErrOwnComputer  = errors.New("paidjobs: a buyer cannot order a job on their own computer")
	ErrBadOrder     = errors.New("paidjobs: invalid order")
	ErrUnknownJob   = errors.New("paidjobs: no order for this job")
	ErrWrongNode    = errors.New("paidjobs: report is from a different computer than the job's")
	ErrPlaceFailed  = errors.New("paidjobs: the coordinator did not place the job")
	errEmptyProduce = errors.New("paidjobs: offer needs a computer and a producer")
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

// Placer places a job with the coordinator and returns the coordinator's job ID.
type Placer func(ctx context.Context, req PlaceRequest) (jobID string, err error)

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
	StatePlaced   State = "placed"   // held and running or waiting to run
	StateSettled  State = "settled"  // reported; producer paid, rest returned
	StateRefunded State = "refunded" // failed or declined; whole hold returned to the buyer
)

// Job is one paid job and what it cost.
type Job struct {
	OrderID  string // Cloudy's own ID; the escrow hold is keyed by it
	JobID    string // the coordinator's job ID
	Buyer    string
	Producer string
	NodeID   string
	Terms    pricing.ComputeTerms // the offer as it stood when ordered
	Held     *big.Rat
	State    State
	Millis   uint64
	Owed     *big.Rat // exact price of the reported run time
	Paid     *big.Rat // what the producer received (Owed, capped at Held)
	Returned *big.Rat // what went back to the buyer
}

// Service holds offers and jobs. It is working state, not a record: offers
// are replaced and jobs move through states. The zero value is not usable;
// call NewService.
type Service struct {
	mu     sync.Mutex
	offers map[string]Offer // by node ID
	jobs   map[string]*Job  // by coordinator job ID
	escrow *escrow.Escrow
	place  Placer
}

// NewService returns a service that holds payments in esc and places jobs with place.
func NewService(esc *escrow.Escrow, place Placer) *Service {
	return &Service{offers: map[string]Offer{}, jobs: map[string]*Job{}, escrow: esc, place: place}
}

// SetOffer records or replaces a producer's offer for a computer. A new
// offer applies to later orders only; jobs already ordered keep their terms.
func (b *Service) SetOffer(o Offer) error {
	if o.NodeID == "" || o.Producer == "" {
		return errEmptyProduce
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

func newOrderID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(b[:]), nil
}

// PlaceOrder prices the order's maximum run time, holds it from the buyer,
// and places the job. If the coordinator refuses, the hold is returned.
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
	orderID, err := newOrderID()
	if err != nil {
		return nil, err
	}
	if err := b.escrow.Hold(orderID, ord.Buyer, held); err != nil {
		return nil, err
	}
	jobID, err := b.place(ctx, ord.Work)
	if err != nil {
		if _, cerr := b.escrow.Cancel(orderID); cerr != nil {
			return nil, fmt.Errorf("%w: %v (and returning the hold failed: %v)", ErrPlaceFailed, err, cerr)
		}
		return nil, fmt.Errorf("%w: %v", ErrPlaceFailed, err)
	}
	j := &Job{OrderID: orderID, JobID: jobID, Buyer: ord.Buyer, Producer: o.Producer, NodeID: o.NodeID,
		Terms: o.Terms, Held: held, State: StatePlaced}
	b.mu.Lock()
	b.jobs[jobID] = j
	b.mu.Unlock()
	return j.copy(), nil
}

// Job returns a copy of a job by the coordinator's job ID.
func (b *Service) Job(jobID string) (*Job, bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	j, ok := b.jobs[jobID]
	if !ok {
		return nil, false
	}
	return j.copy(), true
}

// OnReport settles a job from the computer's signed report, which the relay
// has already verified and forwarded. It has the relay's report-hook shape.
// A report for a job that is not a paid job, or one already settled, is
// ignored; a report from the wrong computer is refused and changes nothing.
func (b *Service) OnReport(_ context.Context, rep employment.JobReport) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	j, ok := b.jobs[rep.JobID]
	if !ok {
		return nil // not a paid job (e.g. placed by someone else)
	}
	if j.State != StatePlaced {
		return nil // already settled; a repeated report changes nothing
	}
	if string(rep.NodeID) != j.NodeID {
		return ErrWrongNode
	}
	if rep.ExitCode != 0 {
		returned, err := b.escrow.Cancel(j.OrderID)
		if err != nil {
			return err
		}
		j.State, j.Paid, j.Returned, j.Owed = StateRefunded, new(big.Rat), returned, new(big.Rat)
		return nil
	}
	ms, err := pricing.ComputeMillis(rep.StartedAt, rep.FinishedAt)
	if err != nil {
		return err
	}
	owed, err := pricing.ComputeAmount(j.Terms, new(big.Int).SetUint64(ms))
	if err != nil {
		return err
	}
	paid, returned, err := b.escrow.Settle(j.OrderID, j.Producer, owed)
	if err != nil {
		return err
	}
	j.State, j.Millis, j.Owed, j.Paid, j.Returned = StateSettled, ms, owed, paid, returned
	return nil
}

// OnDecline returns a paid job's whole hold when its computer declines it,
// after the relay verified the decline and the coordinator accepted it. It has
// the relay's decline-hook shape. Unknown or already-closed jobs are ignored;
// a decline from the wrong computer is refused and changes nothing.
func (b *Service) OnDecline(_ context.Context, d employment.Decline) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	j, ok := b.jobs[d.JobID]
	if !ok || j.State != StatePlaced {
		return nil
	}
	if string(d.NodeID) != j.NodeID {
		return ErrWrongNode
	}
	returned, err := b.escrow.Cancel(j.OrderID)
	if err != nil {
		return err
	}
	j.State, j.Paid, j.Returned, j.Owed = StateRefunded, new(big.Rat), returned, new(big.Rat)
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
