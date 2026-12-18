package market

import (
	"crypto/ed25519"
	"testing"
	"time"
)

// browseFixture appends n computer listings with a sale after every third one,
// so catalogue positions and listing order differ.
func browseFixture(tb testing.TB, n int) *Catalog {
	tb.Helper()
	cat, err := NewCatalog(testPlatform)
	if err != nil {
		tb.Fatal(err)
	}
	seed := make([]byte, ed25519.SeedSize)
	priv := ed25519.NewKeyFromSeed(seed)
	pub := priv.Public().(ed25519.PublicKey)
	for i := 0; i < n; i++ {
		var s SpecRef
		s[0], s[1] = byte(i), byte(i>>8)
		s[31] = 1
		s[2] = byte(i >> 16)
		l, err := NewListing(testPlatform, pub, CategoryComputer, s, AcceptedRails{Fiat: true}, time.Unix(1_700_000_000, 0))
		if err != nil {
			tb.Fatal(err)
		}
		if err := l.Sign(priv); err != nil {
			tb.Fatal(err)
		}
		id, err := cat.AddListing(l)
		if err != nil {
			tb.Fatal(err)
		}
		if i%3 == 2 {
			var ex ExchangeRef
			ex[0], ex[1], ex[2] = byte(i), byte(i>>8), 0xEE
			if err := cat.RecordSale(id, ex, time.Unix(int64(i), 0)); err != nil {
				tb.Fatal(err)
			}
		}
	}
	return cat
}

func TestBrowseReturnsCanonicalListingIDs(t *testing.T) {
	cat := browseFixture(t, 40)
	reopened, err := OpenLog(testPlatform, cat.Log())
	if err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]*Catalog{"live": cat, "reopened": reopened} {
		var want []ListingID
		for _, item := range c.Log() {
			if item.Listing != nil {
				want = append(want, item.Listing.ID())
			}
		}
		var got []ListingID
		start := 0
		for {
			page, err := c.Browse(ListingQuery{Category: CategoryComputer, Start: start, Limit: 7})
			if err != nil {
				t.Fatal(err)
			}
			got = append(got, page.IDs...)
			if page.Next == 0 {
				break
			}
			start = page.Next
		}
		if len(got) != len(want) {
			t.Fatalf("%s: browsed %d ids, want %d", name, len(got), len(want))
		}
		for i := range want {
			if got[i] != want[i] {
				t.Fatalf("%s: id %d = %x, want %x", name, i, got[i][:6], want[i][:6])
			}
		}
	}
}

func TestBrowsePageDoesNotRehashListings(t *testing.T) {
	cat := browseFixture(t, 150)
	q := ListingQuery{Category: CategoryComputer, Limit: 100}
	allocs := testing.AllocsPerRun(50, func() {
		if _, err := cat.Browse(q); err != nil {
			t.Fatal(err)
		}
	})
	// Growing the result slice to 100 ids takes a handful of allocations.
	// Hashing each listing again would take several per listing.
	if allocs > 20 {
		t.Fatalf("a 100-listing page made %.0f allocations", allocs)
	}
}

func BenchmarkBrowsePage(b *testing.B) {
	cat := browseFixture(b, 150)
	q := ListingQuery{Category: CategoryComputer, Limit: 100}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := cat.Browse(q); err != nil {
			b.Fatal(err)
		}
	}
}
