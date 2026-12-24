// Package pricing computes what a member pays a producer, exactly as decision
// 0003 states it (docs/decisions/0003-pricing-margin-storage-measurement.md):
//
//	compute = rate × power draw × run time × (1 + margin)
//	storage = rate × drive power draw × (space used ÷ capacity) × time held × (1 + margin)
//
// Usage is measured in whole numbers (compute in milliseconds, storage in
// byte-seconds of space used), added up exactly, and turned into money only
// at payment, where it is rounded once. No float appears anywhere: amounts are
// exact rationals (math/big) until Settle.
//
// The inputs are stated by the producer and never checked here (decision
// 0002). The unit of money is whatever the frontend settles in (dollars under
// escrow); this package does not know or move money, it only computes amounts.
//
// Status: called by internal/paidjobs, which takes the run length from the
// computer's signed report (the shorter of the stated length and the length
// Cloudy's relay saw) and prices it here. SoHoLINK slice 2 does not meter operator jobs. When a second frontend exists, both
// frontends in a trade must compute the same amount, and the formula will need
// a shared package both can import.
package pricing

import (
	"errors"
	"fmt"
	"math/big"
	"time"
)

// Errors returned for terms that cannot price anything.
var (
	ErrNegativeRate     = errors.New("pricing: electricity rate must not be negative")
	ErrMarginTooLow     = errors.New("pricing: margin below -100% would make the price negative")
	ErrNoCapacity       = errors.New("pricing: drive capacity must be greater than zero")
	ErrNoBlock          = errors.New("pricing: block size must be greater than zero")
	ErrNegativeDuration = errors.New("pricing: end is before start")
	ErrBadDecimal       = errors.New("pricing: not a plain decimal number")
)

// wattSecondsPerKWh converts watt-seconds to kilowatt-hours (1000 W × 3600 s).
const wattSecondsPerKWh = 3_600_000

// Rate is an electricity rate: units of the settlement currency per kWh.
type Rate struct{ r *big.Rat }

// ParseRate reads a plain decimal such as "0.12" (12 cents per kWh) exactly.
// Fractions, exponents and signs other than a leading digit are refused, so a
// stated rate has one obvious meaning.
func ParseRate(s string) (Rate, error) {
	if s == "" {
		return Rate{}, ErrBadDecimal
	}
	dot := false
	for i, c := range s {
		switch {
		case c >= '0' && c <= '9':
		case c == '.' && !dot && i > 0 && i < len(s)-1:
			dot = true
		default:
			return Rate{}, fmt.Errorf("%w: %q", ErrBadDecimal, s)
		}
	}
	r, ok := new(big.Rat).SetString(s)
	if !ok {
		return Rate{}, fmt.Errorf("%w: %q", ErrBadDecimal, s)
	}
	return Rate{r: r}, nil
}

// String prints the rate exactly.
func (r Rate) String() string {
	if r.r == nil {
		return "0"
	}
	return r.r.RatString()
}

func (r Rate) rat() *big.Rat {
	if r.r == nil {
		return new(big.Rat)
	}
	return r.r
}

// Margin is the producer's margin in basis points of the power cost:
// 2500 = +25%, 0 = at cost, -1000 = 10% below cost. It may be negative, but
// not below -10000 (-100%), which would make the price negative.
type Margin int64

func (m Margin) check() error {
	if m < -10000 {
		return ErrMarginTooLow
	}
	return nil
}

// factor returns (1 + margin) exactly.
// It sums in big integers, so no stated margin can wrap around.
func (m Margin) factor() *big.Rat {
	num := new(big.Int).Add(big.NewInt(10000), big.NewInt(int64(m)))
	return new(big.Rat).SetFrac(num, big.NewInt(10000))
}

// ComputeTerms are what a producer states for compute.
type ComputeTerms struct {
	Rate       Rate
	DrawMilliW uint64 // power draw while running, in milliwatts (5 W = 5000)
	Margin     Margin
}

// StorageTerms are what a producer states for storage.
type StorageTerms struct {
	Rate          Rate
	DriveMilliW   uint64 // the drive's power draw, in milliwatts
	CapacityBytes uint64 // the drive's capacity in bytes
	Margin        Margin
}

// ComputeMillis returns run time in whole milliseconds; any fraction of a
// millisecond rounds up (decision 0003).
func ComputeMillis(start, end time.Time) (uint64, error) {
	d := end.Sub(start)
	if d < 0 {
		return 0, ErrNegativeDuration
	}
	ms := d / time.Millisecond
	if d%time.Millisecond != 0 {
		ms++
	}
	return uint64(ms), nil
}

// HeldSeconds returns time held in whole seconds; any fraction of a second
// rounds up (decision 0003).
func HeldSeconds(start, end time.Time) (uint64, error) {
	d := end.Sub(start)
	if d < 0 {
		return 0, ErrNegativeDuration
	}
	s := d / time.Second
	if d%time.Second != 0 {
		s++
	}
	return uint64(s), nil
}

// SpaceUsed rounds a size up to whole blocks: a 1-byte file takes one block.
func SpaceUsed(sizeBytes, blockBytes uint64) (*big.Int, error) {
	if blockBytes == 0 {
		return nil, ErrNoBlock
	}
	blocks := new(big.Int).SetUint64(sizeBytes / blockBytes)
	if sizeBytes%blockBytes != 0 {
		blocks.Add(blocks, big.NewInt(1))
	}
	return blocks.Mul(blocks, new(big.Int).SetUint64(blockBytes)), nil
}

// Usage adds up metered usage exactly. Storage uses big integers because
// byte-seconds overflow 64 bits after a few terabyte-months. The zero value is
// ready to use; Usage is not safe for concurrent use.
type Usage struct {
	computeMillis      big.Int
	storageByteSeconds big.Int
}

// AddCompute adds run time in milliseconds.
func (u *Usage) AddCompute(millis uint64) {
	u.computeMillis.Add(&u.computeMillis, new(big.Int).SetUint64(millis))
}

// AddStorage adds space used (bytes, already rounded to the block) held for
// the given whole seconds.
func (u *Usage) AddStorage(spaceUsed *big.Int, seconds uint64) {
	bs := new(big.Int).Mul(spaceUsed, new(big.Int).SetUint64(seconds))
	u.storageByteSeconds.Add(&u.storageByteSeconds, bs)
}

// ComputeMillis returns the total run time in milliseconds.
func (u *Usage) ComputeMillis() *big.Int { return new(big.Int).Set(&u.computeMillis) }

// StorageByteSeconds returns the total storage usage in byte-seconds.
func (u *Usage) StorageByteSeconds() *big.Int { return new(big.Int).Set(&u.storageByteSeconds) }

// ComputeAmount is the exact price of the given run time:
// rate × (mW ÷ 1000) × (ms ÷ 1000) ÷ 3,600,000 × (1 + margin).
func ComputeAmount(t ComputeTerms, millis *big.Int) (*big.Rat, error) {
	if t.Rate.rat().Sign() < 0 {
		return nil, ErrNegativeRate
	}
	if err := t.Margin.check(); err != nil {
		return nil, err
	}
	// milliwatt-milliseconds → watt-seconds is ÷ 1,000,000.
	energy := new(big.Int).Mul(new(big.Int).SetUint64(t.DrawMilliW), millis)
	kwh := new(big.Rat).SetFrac(energy, big.NewInt(1_000_000*wattSecondsPerKWh))
	return amount(t.Rate, kwh, t.Margin), nil
}

// StorageAmount is the exact price of the given storage usage:
// rate × (mW ÷ 1000) × (byte-seconds ÷ capacity) ÷ 3,600,000 × (1 + margin).
func StorageAmount(t StorageTerms, byteSeconds *big.Int) (*big.Rat, error) {
	if t.Rate.rat().Sign() < 0 {
		return nil, ErrNegativeRate
	}
	if err := t.Margin.check(); err != nil {
		return nil, err
	}
	if t.CapacityBytes == 0 {
		return nil, ErrNoCapacity
	}
	// milliwatt × byte-seconds ÷ capacity bytes = milliwatt-seconds of the share used.
	num := new(big.Int).Mul(new(big.Int).SetUint64(t.DriveMilliW), byteSeconds)
	den := new(big.Int).Mul(new(big.Int).SetUint64(t.CapacityBytes), big.NewInt(1000*wattSecondsPerKWh))
	kwh := new(big.Rat).SetFrac(num, den)
	return amount(t.Rate, kwh, t.Margin), nil
}

func amount(r Rate, kwh *big.Rat, m Margin) *big.Rat {
	a := new(big.Rat).Mul(r.rat(), kwh)
	return a.Mul(a, m.factor())
}

// Rounding says how Settle rounds. Decision 0003 leaves the rule open, so a
// caller must choose one explicitly; there is no default.
type Rounding int

const (
	_           Rounding = iota // zero value is invalid on purpose
	RoundDown                   // toward zero
	RoundHalfUp                 // to the nearest; halves go up
)

// ErrNoRounding is returned when Settle is called without a rounding rule.
var ErrNoRounding = errors.New("pricing: choose a rounding rule; decision 0003 leaves it open")

// Settle turns an exact amount into whole minor units (cents when minorPerUnit
// is 100). It is the only place money is rounded.
func Settle(amount *big.Rat, minorPerUnit int64, rule Rounding) (*big.Int, error) {
	if minorPerUnit <= 0 {
		return nil, errors.New("pricing: minor units per unit must be positive")
	}
	if amount.Sign() < 0 {
		return nil, errors.New("pricing: a price is never negative")
	}
	scaled := new(big.Rat).Mul(amount, new(big.Rat).SetInt64(minorPerUnit))
	q, r := new(big.Int).QuoRem(scaled.Num(), scaled.Denom(), new(big.Int))
	switch rule {
	case RoundDown:
		return q, nil
	case RoundHalfUp:
		// r/den >= 1/2  ⇔  2r >= den
		if new(big.Int).Lsh(r, 1).Cmp(scaled.Denom()) >= 0 {
			q.Add(q, big.NewInt(1))
		}
		return q, nil
	default:
		return nil, ErrNoRounding
	}
}
