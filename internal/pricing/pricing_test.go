package pricing

import (
	"errors"
	"math/big"
	"testing"
	"time"
)

func rate(t *testing.T, s string) Rate {
	t.Helper()
	r, err := ParseRate(s)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func ratEq(t *testing.T, got *big.Rat, want string) {
	t.Helper()
	w, ok := new(big.Rat).SetString(want)
	if !ok {
		t.Fatalf("bad want %q", want)
	}
	if got.Cmp(w) != 0 {
		t.Errorf("amount = %s, want exactly %s", got.RatString(), w.RatString())
	}
}

// The worked example in decision 0003: a 5 W, 1 TB drive holding 100 GB for
// 730 hours at 12¢/kWh is 0.365 kWh, so $0.0438 before margin — exactly.
func TestStorageAmount_Decision0003Example(t *testing.T) {
	terms := StorageTerms{Rate: rate(t, "0.12"), DriveMilliW: 5000, CapacityBytes: 1_000_000_000_000}
	var u Usage
	u.AddStorage(big.NewInt(100_000_000_000), 730*3600)
	got, err := StorageAmount(terms, u.StorageByteSeconds())
	if err != nil {
		t.Fatal(err)
	}
	ratEq(t, got, "0.0438")

	terms.Margin = 2500 // +25%
	got, _ = StorageAmount(terms, u.StorageByteSeconds())
	ratEq(t, got, "0.05475")
}

// 5 W for one hour is 0.005 kWh; at 12¢ that is 0.06¢. A 0.4 s job is 400 ms.
func TestComputeAmount_ExactAndMilliseconds(t *testing.T) {
	terms := ComputeTerms{Rate: rate(t, "0.12"), DrawMilliW: 5000}
	got, err := ComputeAmount(terms, big.NewInt(3_600_000))
	if err != nil {
		t.Fatal(err)
	}
	ratEq(t, got, "0.0006")

	start := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	ms, err := ComputeMillis(start, start.Add(400*time.Millisecond))
	if err != nil || ms != 400 {
		t.Fatalf("0.4 s = %d ms, %v; want 400", ms, err)
	}
	if ms, _ := ComputeMillis(start, start.Add(400*time.Microsecond)); ms != 1 {
		t.Errorf("0.4 ms = %d ms; want 1 (fractions round up)", ms)
	}
	if ms, _ := ComputeMillis(start, start); ms != 0 {
		t.Errorf("zero run = %d ms; want 0", ms)
	}
	if _, err := ComputeMillis(start, start.Add(-time.Second)); !errors.Is(err, ErrNegativeDuration) {
		t.Errorf("end before start = %v", err)
	}
}

func TestHeldSecondsAndSpaceUsed_RoundUp(t *testing.T) {
	start := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	if s, _ := HeldSeconds(start, start.Add(1500*time.Millisecond)); s != 2 {
		t.Errorf("1.5 s held = %d; want 2", s)
	}
	if s, _ := HeldSeconds(start, start.Add(3*time.Second)); s != 3 {
		t.Errorf("3 s held = %d; want 3", s)
	}
	for size, want := range map[uint64]int64{0: 0, 1: 4096, 4096: 4096, 4097: 8192} {
		got, err := SpaceUsed(size, 4096)
		if err != nil || got.Int64() != want {
			t.Errorf("SpaceUsed(%d) = %v, %v; want %d", size, got, err, want)
		}
	}
	if _, err := SpaceUsed(1, 0); !errors.Is(err, ErrNoBlock) {
		t.Errorf("zero block = %v", err)
	}
}

// Small amounts add up instead of rounding away: a 4 KB block for one second
// is far below a cent, but a month of them is counted exactly.
func TestTinyAmountsAccumulateExactly(t *testing.T) {
	terms := StorageTerms{Rate: rate(t, "0.12"), DriveMilliW: 5000, CapacityBytes: 1_000_000_000_000}
	var u Usage
	block, _ := SpaceUsed(1, 4096)
	for i := 0; i < 1000; i++ {
		u.AddStorage(block, 1)
	}
	got, _ := StorageAmount(terms, u.StorageByteSeconds())
	one, _ := StorageAmount(terms, new(big.Int).Mul(block, big.NewInt(1)))
	want := new(big.Rat).Mul(one, big.NewRat(1000, 1))
	if got.Cmp(want) != 0 || got.Sign() == 0 {
		t.Errorf("1000 tiny uses = %s, want %s (non-zero)", got.RatString(), want.RatString())
	}
}

// Byte-seconds pass 64 bits after a few TB-months; the counter must not wrap.
func TestUsage_NoOverflow(t *testing.T) {
	var u Usage
	tb := new(big.Int).SetUint64(1_000_000_000_000)
	for i := 0; i < 10; i++ { // 10 TB-months ≈ 2.6e19 byte-seconds > 2^64
		u.AddStorage(tb, 30*24*3600)
	}
	want := new(big.Int).Mul(tb, big.NewInt(10*30*24*3600))
	if u.StorageByteSeconds().Cmp(want) != 0 {
		t.Errorf("total = %s, want %s", u.StorageByteSeconds(), want)
	}
	if u.StorageByteSeconds().IsUint64() {
		t.Error("test did not exceed 64 bits")
	}
}

func TestMargin_NegativeAllowedButNotBelowFree(t *testing.T) {
	terms := ComputeTerms{Rate: rate(t, "0.12"), DrawMilliW: 5000, Margin: -5000} // half price
	got, err := ComputeAmount(terms, big.NewInt(3_600_000))
	if err != nil {
		t.Fatal(err)
	}
	ratEq(t, got, "0.0003")
	terms.Margin = -10000 // free
	got, _ = ComputeAmount(terms, big.NewInt(3_600_000))
	ratEq(t, got, "0")
	terms.Margin = -10001
	if _, err := ComputeAmount(terms, big.NewInt(1)); !errors.Is(err, ErrMarginTooLow) {
		t.Errorf("margin below -100%% = %v", err)
	}
}

func TestParseRate(t *testing.T) {
	for _, ok := range []string{"0.12", "12", "0.1234567"} {
		if _, err := ParseRate(ok); err != nil {
			t.Errorf("ParseRate(%q) = %v", ok, err)
		}
	}
	for _, bad := range []string{"", "-0.12", ".12", "12.", "1/8", "1e-2", "0.1.2", " 0.12", "0,12"} {
		if _, err := ParseRate(bad); err == nil {
			t.Errorf("ParseRate(%q) accepted", bad)
		}
	}
	if r := rate(t, "0.12"); r.String() != "3/25" {
		t.Errorf("0.12 = %s", r)
	}
}

func TestSettle_RoundsOnceByChosenRule(t *testing.T) {
	a, _ := new(big.Rat).SetString("0.0438") // 4.38 cents
	if c, _ := Settle(a, 100, RoundDown); c.Int64() != 4 {
		t.Errorf("down = %v", c)
	}
	if c, _ := Settle(a, 100, RoundHalfUp); c.Int64() != 4 {
		t.Errorf("half-up 4.38 = %v", c)
	}
	h, _ := new(big.Rat).SetString("0.045")
	if c, _ := Settle(h, 100, RoundHalfUp); c.Int64() != 5 {
		t.Errorf("half-up 4.5 = %v", c)
	}
	if _, err := Settle(a, 100, 0); !errors.Is(err, ErrNoRounding) {
		t.Errorf("no rule chosen = %v", err)
	}
	if _, err := Settle(new(big.Rat).SetInt64(-1), 100, RoundDown); err == nil {
		t.Error("negative amount settled")
	}
}

// A huge stated margin must not wrap into a negative price.
func TestMargin_HugeDoesNotWrap(t *testing.T) {
	terms := ComputeTerms{Rate: rate(t, "0.12"), DrawMilliW: 5000, Margin: Margin(1<<63 - 1)}
	got, err := ComputeAmount(terms, big.NewInt(3_600_000))
	if err != nil {
		t.Fatal(err)
	}
	if got.Sign() <= 0 {
		t.Errorf("huge margin gave price %s; want positive", got.RatString())
	}
}

func TestStorageAmount_NoCapacity(t *testing.T) {
	terms := StorageTerms{Rate: rate(t, "0.12"), DriveMilliW: 5000}
	if _, err := StorageAmount(terms, big.NewInt(1)); !errors.Is(err, ErrNoCapacity) {
		t.Errorf("zero capacity = %v; want ErrNoCapacity", err)
	}
}

func TestSettle_RefusesBadMinorUnits(t *testing.T) {
	a, _ := new(big.Rat).SetString("0.0438")
	for _, minor := range []int64{0, -100} {
		if _, err := Settle(a, minor, RoundDown); err == nil {
			t.Errorf("minorPerUnit %d accepted", minor)
		}
	}
}
