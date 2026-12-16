// Package escrow holds a buyer's payment for a paid job until the job is
// reported, then pays the producer and returns the rest (decision 0002:
// "escrow where that is the standard of both networks: the consumer's payment
// is held by the operator and released to the producer").
//
// STAND-IN: TEST MONEY ONLY. Holding members' real dollars may need an escrow
// licence; NTARI's questions to counsel ask exactly that. Until counsel
// answers, this ledger moves test money: balances are seeded by the operator
// (SeedTestBalance), never bought, and never leave the platform. Switching to
// real money is a later decision, not a flag in this package.
//
// Escrow is NOT member credit. It never imports internal/economy and never
// builds an economy.Spend: escrowed money and community credit are never mixed
// (decision 0002, the economy-layer wall). Amounts are exact rationals
// (math/big), with no rounding inside the ledger; rounding at payment needs a
// rule decision 0003 has not made, and test money does not need one.
//
// Invariant: for every account, nothing goes below zero, and the sum of all
// balances plus all open holds always equals the sum of all seeded amounts.
// The zero value is not usable; call New. An Escrow is safe for concurrent use.
package escrow

import (
	"errors"
	"fmt"
	"math/big"
	"sync"
)

// Errors returned by the ledger. Nothing changes when one is returned.
var (
	ErrNegativeAmount    = errors.New("escrow: amount must not be negative")
	ErrInsufficientFunds = errors.New("escrow: not enough available balance to hold")
	ErrHoldExists        = errors.New("escrow: a hold already exists for this job")
	ErrNoHold            = errors.New("escrow: no open hold for this job")
	ErrEmptyAccount      = errors.New("escrow: account must not be empty")
	ErrSelfPayment       = errors.New("escrow: buyer and producer must be different accounts")
)

type hold struct {
	buyer  string
	amount *big.Rat
}

// Escrow is an in-memory test-money ledger.
type Escrow struct {
	mu       sync.Mutex
	balances map[string]*big.Rat
	holds    map[string]hold // by job ID
	seeded   *big.Rat
}

// New returns an empty ledger.
func New() *Escrow {
	return &Escrow{balances: map[string]*big.Rat{}, holds: map[string]hold{}, seeded: new(big.Rat)}
}

func nonNegative(a *big.Rat) error {
	if a == nil || a.Sign() < 0 {
		return ErrNegativeAmount
	}
	return nil
}

func (e *Escrow) bal(account string) *big.Rat {
	b, ok := e.balances[account]
	if !ok {
		b = new(big.Rat)
		e.balances[account] = b
	}
	return b
}

// SeedTestBalance adds test money to an account. It is the only way money
// enters the ledger, and it exists only because this is test money.
func (e *Escrow) SeedTestBalance(account string, amount *big.Rat) error {
	if account == "" {
		return ErrEmptyAccount
	}
	if err := nonNegative(amount); err != nil {
		return err
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	e.bal(account).Add(e.bal(account), amount)
	e.seeded.Add(e.seeded, amount)
	return nil
}

// Balance returns an account's available balance (open holds excluded).
func (e *Escrow) Balance(account string) *big.Rat {
	e.mu.Lock()
	defer e.mu.Unlock()
	if b, ok := e.balances[account]; ok {
		return new(big.Rat).Set(b)
	}
	return new(big.Rat)
}

// Held returns the amount held for a job, and whether a hold is open.
func (e *Escrow) Held(jobID string) (*big.Rat, bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	h, ok := e.holds[jobID]
	if !ok {
		return new(big.Rat), false
	}
	return new(big.Rat).Set(h.amount), true
}

// Hold moves amount from the buyer's available balance into a hold for the
// job. A job has at most one hold.
func (e *Escrow) Hold(jobID, buyer string, amount *big.Rat) error {
	if jobID == "" || buyer == "" {
		return ErrEmptyAccount
	}
	if err := nonNegative(amount); err != nil {
		return err
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if _, ok := e.holds[jobID]; ok {
		return ErrHoldExists
	}
	b := e.bal(buyer)
	if b.Cmp(amount) < 0 {
		return fmt.Errorf("%w: available %s, hold %s", ErrInsufficientFunds, b.RatString(), amount.RatString())
	}
	b.Sub(b, amount)
	e.holds[jobID] = hold{buyer: buyer, amount: new(big.Rat).Set(amount)}
	return nil
}

// Settle closes a job's hold: the producer receives the owed amount, capped
// at what was held, and the buyer gets the rest back. It returns what the
// producer received and what was returned. A producer is never paid more than
// the buyer agreed to hold.
func (e *Escrow) Settle(jobID, producer string, owed *big.Rat) (paid, returned *big.Rat, err error) {
	if producer == "" {
		return nil, nil, ErrEmptyAccount
	}
	if err := nonNegative(owed); err != nil {
		return nil, nil, err
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	h, ok := e.holds[jobID]
	if !ok {
		return nil, nil, ErrNoHold
	}
	if h.buyer == producer {
		return nil, nil, ErrSelfPayment
	}
	paid = new(big.Rat).Set(owed)
	if paid.Cmp(h.amount) > 0 {
		paid.Set(h.amount)
	}
	returned = new(big.Rat).Sub(h.amount, paid)
	e.bal(producer).Add(e.bal(producer), paid)
	e.bal(h.buyer).Add(e.bal(h.buyer), returned)
	delete(e.holds, jobID)
	return paid, returned, nil
}

// Cancel closes a job's hold and returns all of it to the buyer.
func (e *Escrow) Cancel(jobID string) (*big.Rat, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	h, ok := e.holds[jobID]
	if !ok {
		return nil, ErrNoHold
	}
	e.bal(h.buyer).Add(e.bal(h.buyer), h.amount)
	delete(e.holds, jobID)
	return new(big.Rat).Set(h.amount), nil
}

// Conserved reports whether balances plus open holds equal everything seeded.
// It should always be true; tests and callers can assert it.
func (e *Escrow) Conserved() bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	total := new(big.Rat)
	for _, b := range e.balances {
		if b.Sign() < 0 {
			return false
		}
		total.Add(total, b)
	}
	for _, h := range e.holds {
		total.Add(total, h.amount)
	}
	return total.Cmp(e.seeded) == 0
}
