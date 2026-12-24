package escrow

import (
	"errors"
	"math/big"
	"sync"
	"testing"
)

func r(s string) *big.Rat {
	v, ok := new(big.Rat).SetString(s)
	if !ok {
		panic(s)
	}
	return v
}

func eq(t *testing.T, name string, got *big.Rat, want string) {
	t.Helper()
	if got.Cmp(r(want)) != 0 {
		t.Errorf("%s = %s, want %s", name, got.RatString(), want)
	}
}

func TestHoldSettle_PaysOwedAndReturnsRest(t *testing.T) {
	e := New()
	if err := e.SeedTestBalance("buyer", r("10")); err != nil {
		t.Fatal(err)
	}
	if err := e.Hold("o1", "buyer", r("1.50")); err != nil {
		t.Fatal(err)
	}
	eq(t, "buyer available", e.Balance("buyer"), "8.5")
	paid, ret, err := e.Settle("o1", "producer", r("0.0438"))
	if err != nil {
		t.Fatal(err)
	}
	eq(t, "paid", paid, "0.0438")
	eq(t, "returned", ret, "1.4562")
	eq(t, "producer", e.Balance("producer"), "0.0438")
	eq(t, "buyer", e.Balance("buyer"), "9.9562")
	if _, open := e.Held("o1"); open {
		t.Error("hold still open after settle")
	}
	if !e.Conserved() {
		t.Error("money not conserved")
	}
}

// The producer never receives more than the buyer agreed to hold.
func TestSettle_CappedAtHold(t *testing.T) {
	e := New()
	_ = e.SeedTestBalance("buyer", r("1"))
	_ = e.Hold("o1", "buyer", r("0.25"))
	paid, ret, err := e.Settle("o1", "producer", r("5"))
	if err != nil {
		t.Fatal(err)
	}
	eq(t, "paid", paid, "0.25")
	eq(t, "returned", ret, "0")
	eq(t, "buyer", e.Balance("buyer"), "0.75")
}

func TestCancel_ReturnsEverything(t *testing.T) {
	e := New()
	_ = e.SeedTestBalance("buyer", r("1"))
	_ = e.Hold("o1", "buyer", r("0.4"))
	got, err := e.Cancel("o1")
	if err != nil {
		t.Fatal(err)
	}
	eq(t, "returned", got, "0.4")
	eq(t, "buyer", e.Balance("buyer"), "1")
	if _, err := e.Cancel("o1"); !errors.Is(err, ErrNoHold) {
		t.Errorf("second cancel = %v", err)
	}
}

func TestRefusals_ChangeNothing(t *testing.T) {
	e := New()
	_ = e.SeedTestBalance("buyer", r("1"))
	if err := e.Hold("o1", "buyer", r("2")); !errors.Is(err, ErrInsufficientFunds) {
		t.Errorf("hold above balance = %v", err)
	}
	if err := e.Hold("o1", "buyer", r("-1")); !errors.Is(err, ErrNegativeAmount) {
		t.Errorf("negative hold = %v", err)
	}
	if err := e.SeedTestBalance("buyer", r("-1")); !errors.Is(err, ErrNegativeAmount) {
		t.Errorf("negative seed = %v", err)
	}
	_ = e.Hold("o1", "buyer", r("0.5"))
	if err := e.Hold("o1", "buyer", r("0.1")); !errors.Is(err, ErrHoldExists) {
		t.Errorf("second hold = %v", err)
	}
	if _, _, err := e.Settle("o1", "buyer", r("0.1")); !errors.Is(err, ErrSelfPayment) {
		t.Errorf("paying the buyer = %v", err)
	}
	if _, _, err := e.Settle("o1", "producer", r("-0.1")); !errors.Is(err, ErrNegativeAmount) {
		t.Errorf("negative owed = %v", err)
	}
	if _, _, err := e.Settle("nope", "producer", r("0.1")); !errors.Is(err, ErrNoHold) {
		t.Errorf("settle without hold = %v", err)
	}
	eq(t, "buyer", e.Balance("buyer"), "0.5")
	held, _ := e.Held("o1")
	eq(t, "held", held, "0.5")
	if !e.Conserved() {
		t.Error("money not conserved")
	}
}

func TestConcurrentUse_Conserves(t *testing.T) {
	e := New()
	_ = e.SeedTestBalance("buyer", r("100"))
	var wg sync.WaitGroup
	for i := 0; i < 50; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			id := string(rune('A'+i%26)) + string(rune('a'+i/26))
			if e.Hold(id, "buyer", r("1")) == nil {
				_, _, _ = e.Settle(id, "producer", r("1/3"))
			}
		}(i)
	}
	wg.Wait()
	if !e.Conserved() {
		t.Error("money not conserved under concurrent use")
	}
	total := new(big.Rat).Add(e.Balance("buyer"), e.Balance("producer"))
	eq(t, "total", total, "100")
}
