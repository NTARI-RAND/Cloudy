package paidjobs

import (
	"context"
	"encoding/json"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/NTARI-RAND/sohocloud-protocol/coordinator"
	"github.com/NTARI-RAND/sohocloud-protocol/employment"
	"github.com/NTARI-RAND/sohocloud-protocol/identity"

	"github.com/NTARI-RAND/Cloudy/internal/escrow"
	"github.com/NTARI-RAND/Cloudy/internal/noderelay"
	"github.com/NTARI-RAND/Cloudy/internal/pricing"
)

const node = "3f2b8c1e-6a4d-4b7e-9c1f-0a2b3c4d5e6f"

var t0 = time.Date(2027, 1, 5, 9, 0, 0, 0, time.UTC)

func rat(s string) *big.Rat {
	v, ok := new(big.Rat).SetString(s)
	if !ok {
		panic(s)
	}
	return v
}

func ratEq(t *testing.T, name string, got *big.Rat, want string) {
	t.Helper()
	if got == nil || got.Cmp(rat(want)) != 0 {
		t.Errorf("%s = %v, want %s", name, got, want)
	}
}

// 12¢/kWh, 5 W, no margin: one hour costs exactly $0.0006.
func terms(t *testing.T, margin pricing.Margin) pricing.ComputeTerms {
	t.Helper()
	r, err := pricing.ParseRate("0.12")
	if err != nil {
		t.Fatal(err)
	}
	return pricing.ComputeTerms{Rate: r, DrawMilliW: 5000, Margin: margin}
}

type fakePlacer struct {
	mu   sync.Mutex
	ids  []string
	reqs []PlaceRequest
	err  error
	ctxs []context.Context
}

func (f *fakePlacer) place(ctx context.Context, jobID string, req PlaceRequest) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.ids = append(f.ids, jobID)
	f.reqs = append(f.reqs, req)
	f.ctxs = append(f.ctxs, ctx)
	return f.err
}

type clock struct{ t time.Time }

func (c *clock) now() time.Time               { return c.t }
func (c *clock) add(d time.Duration)          { c.t = c.t.Add(d) }
func (c *clock) at(d time.Duration) time.Time { return t0.Add(d) }

func setup(t *testing.T) (*Service, *escrow.Escrow, *fakePlacer, *clock) {
	t.Helper()
	esc := escrow.New()
	if err := esc.SeedTestBalance("buyer", rat("1")); err != nil {
		t.Fatal(err)
	}
	fp := &fakePlacer{}
	c := &clock{t: t0}
	b := NewService(esc, fp.place)
	b.Now = c.now
	if err := b.SetOffer(Offer{NodeID: node, Producer: "producer", Terms: terms(t, 0)}); err != nil {
		t.Fatal(err)
	}
	return b, esc, fp, c
}

func order(maxRun time.Duration) Order {
	return Order{Buyer: "buyer", MaxRun: maxRun, MaxAmount: rat("1000"), Work: PlaceRequest{NodeID: node, WorkloadType: "batch_compute",
		ContainerImage: "img@sha256:00", CPUCores: 1, RAMMB: 512}}
}

// observed builds a report the relay saw: handed out at handed (as the relay
// records it), stated to run from start for run, arriving at received.
func observed(jobID string, start time.Time, run time.Duration, exit int, handed, received time.Time) noderelay.ObservedReport {
	return noderelay.ObservedReport{
		Report:      employment.JobReport{JobID: jobID, NodeID: identity.NodeID(node), ExitCode: exit, StartedAt: start, FinishedAt: start.Add(run)},
		FirstHanded: handed, Received: received,
	}
}

// handOff hands a job to its computer at the given time, as the relay does.
func handOff(t *testing.T, b *Service, jobID string, at time.Time) {
	t.Helper()
	if !b.ClaimHandOff(node, jobID, at) {
		t.Fatalf("hand-off of %s refused", jobID)
	}
}

// The whole flow: hold the maximum, hand the job out, run 30 minutes of a
// 1-hour maximum, pay the producer exactly half and return the rest.
func TestPaidJob_HoldRunSettle(t *testing.T) {
	b, esc, fp, c := setup(t)
	j, err := b.PlaceOrder(context.Background(), order(time.Hour))
	if err != nil || j.State != StatePlaced {
		t.Fatalf("place = %v, %v", j, err)
	}
	ratEq(t, "held", j.Held, "0.0006")
	ratEq(t, "buyer available after hold", esc.Balance("buyer"), "0.9994")
	if len(fp.ids) != 1 || fp.ids[0] != j.JobID || fp.reqs[0].NodeID != node {
		t.Errorf("placed = %v %+v", fp.ids, fp.reqs)
	}

	handed := c.at(time.Minute)
	handOff(t, b, j.JobID, handed)
	c.add(time.Hour)
	if err := b.OnReport(context.Background(), observed(j.JobID, handed, 30*time.Minute, 0, handed, handed.Add(30*time.Minute))); err != nil {
		t.Fatal(err)
	}
	got, _ := b.Job(j.JobID)
	if got.State != StateSettled || got.Millis != 1_800_000 {
		t.Errorf("job = %s, %d ms", got.State, got.Millis)
	}
	ratEq(t, "paid", got.Paid, "0.0003")
	ratEq(t, "returned", got.Returned, "0.0003")
	ratEq(t, "producer", esc.Balance("producer"), "0.0003")
	if !esc.Conserved() {
		t.Error("money not conserved")
	}
	// A repeated report changes nothing.
	_ = b.OnReport(context.Background(), observed(j.JobID, handed, 30*time.Minute, 0, handed, handed.Add(30*time.Minute)))
	ratEq(t, "producer after repeat", esc.Balance("producer"), "0.0003")
}

// The pay is the shorter of the stated length and the length Cloudy saw, so
// a backdated report is cut to what Cloudy saw.
func TestPaidJob_BackdatedReportIsCut(t *testing.T) {
	b, esc, _, c := setup(t)
	j, _ := b.PlaceOrder(context.Background(), order(time.Hour))
	handed := c.at(10 * time.Minute)
	handOff(t, b, j.JobID, handed)
	received := handed.Add(time.Second) // the job really took one second
	if err := b.OnReport(context.Background(), observed(j.JobID, handed.Add(-50*time.Minute), 2*time.Hour, 0, handed, received)); err != nil {
		t.Fatal(err)
	}
	got, _ := b.Job(j.JobID)
	if got.Millis != 1000 {
		t.Errorf("paid length = %d ms, want 1000", got.Millis)
	}
	ratEq(t, "paid for one second", esc.Balance("producer"), "1/6000000")

	// No hand-off recorded anywhere: Cloudy's length counts from the order.
	j2, _ := b.PlaceOrder(context.Background(), order(time.Hour))
	ordered := c.now()
	if err := b.OnReport(context.Background(), observed(j2.JobID, ordered.Add(-24*time.Hour), 24*time.Hour+time.Second, 0, time.Time{}, ordered.Add(time.Second))); err != nil {
		t.Fatal(err)
	}
	if got, _ := b.Job(j2.JobID); got.Millis != 1000 {
		t.Errorf("length from the order = %d ms, want 1000", got.Millis)
	}
}

// A computer whose clock is 90 seconds fast (inside the relay's 2-minute
// window) still gets paid for its whole 60-second job: each length uses one
// clock, so the offset cancels out.
func TestPaidJob_FastComputerClockStillPaid(t *testing.T) {
	b, _, _, c := setup(t)
	j, _ := b.PlaceOrder(context.Background(), order(time.Hour))
	handed := c.at(time.Minute)
	handOff(t, b, j.JobID, handed)
	realStart := handed.Add(2 * time.Second)
	realFinish := realStart.Add(60 * time.Second)
	fast := 90 * time.Second
	obs := observed(j.JobID, realStart.Add(fast), 60*time.Second, 0, handed, realFinish.Add(200*time.Millisecond))
	if err := b.OnReport(context.Background(), obs); err != nil {
		t.Fatal(err)
	}
	if got, _ := b.Job(j.JobID); got.State != StateSettled || got.Millis != 60_000 {
		t.Errorf("fast clock: %s, %d ms; want settled at 60000", got.State, got.Millis)
	}
}

// A report that finishes before it starts closes the job at zero cost
// instead of leaving the hold open.
func TestPaidJob_FinishBeforeStartClosesAtZero(t *testing.T) {
	b, esc, _, c := setup(t)
	j, _ := b.PlaceOrder(context.Background(), order(time.Hour))
	start := c.at(10 * time.Minute)
	handOff(t, b, j.JobID, start)
	if err := b.OnReport(context.Background(), observed(j.JobID, start, -time.Minute, 0, start, start.Add(time.Minute))); err != nil {
		t.Fatalf("report = %v", err)
	}
	got, _ := b.Job(j.JobID)
	if got.State != StateSettled || got.Millis != 0 {
		t.Errorf("job = %s, %d ms; want settled at 0", got.State, got.Millis)
	}
	ratEq(t, "buyer", esc.Balance("buyer"), "1")
}

func TestPaidJob_OverrunCappedAtHold(t *testing.T) {
	b, esc, _, c := setup(t)
	j, _ := b.PlaceOrder(context.Background(), order(time.Hour))
	start := c.now()
	handOff(t, b, j.JobID, start)
	if err := b.OnReport(context.Background(), observed(j.JobID, start, 3*time.Hour, 0, start, start.Add(3*time.Hour))); err != nil {
		t.Fatal(err)
	}
	got, _ := b.Job(j.JobID)
	ratEq(t, "owed", got.Owed, "0.0018")
	ratEq(t, "paid", got.Paid, "0.0006")
	ratEq(t, "buyer", esc.Balance("buyer"), "0.9994")
}

func TestPaidJob_FailedAndDeclinedRefunded(t *testing.T) {
	b, esc, _, c := setup(t)
	j, _ := b.PlaceOrder(context.Background(), order(time.Hour))
	_ = b.OnReport(context.Background(), observed(j.JobID, c.now(), time.Minute, 1, c.now(), c.now().Add(time.Minute)))
	if got, _ := b.Job(j.JobID); got.State != StateRefunded || got.Reason != ReasonFailed {
		t.Errorf("failed job = %s (%s)", got.State, got.Reason)
	}
	j2, _ := b.PlaceOrder(context.Background(), order(time.Hour))
	wrong := employment.Decline{JobID: j2.JobID, NodeID: "9a8b7c6d-5e4f-4a3b-8c2d-1e0f9a8b7c6d"}
	if err := b.OnDecline(context.Background(), wrong); !errors.Is(err, ErrWrongNode) {
		t.Errorf("decline from another computer = %v", err)
	}
	if err := b.OnDecline(context.Background(), employment.Decline{JobID: j2.JobID, NodeID: identity.NodeID(node)}); err != nil {
		t.Fatal(err)
	}
	if got, _ := b.Job(j2.JobID); got.State != StateRefunded || got.Reason != ReasonDeclined {
		t.Errorf("declined job = %s (%s)", got.State, got.Reason)
	}
	ratEq(t, "buyer", esc.Balance("buyer"), "1")
	if !esc.Conserved() {
		t.Error("money not conserved")
	}
}

func TestPaidJob_WrongNodeReportRefused(t *testing.T) {
	b, esc, _, c := setup(t)
	j, _ := b.PlaceOrder(context.Background(), order(time.Hour))
	obs := observed(j.JobID, c.now(), time.Minute, 0, c.now(), c.now().Add(time.Minute))
	obs.Report.NodeID = "9a8b7c6d-5e4f-4a3b-8c2d-1e0f9a8b7c6d"
	if err := b.OnReport(context.Background(), obs); !errors.Is(err, ErrWrongNode) {
		t.Errorf("wrong node = %v", err)
	}
	if held, open := esc.Held(j.JobID); !open || held.Cmp(rat("0.0006")) != 0 {
		t.Error("a report from the wrong computer touched the hold")
	}
	if b.ClaimHandOff("9a8b7c6d-5e4f-4a3b-8c2d-1e0f9a8b7c6d", j.JobID, c.now()) {
		t.Error("the job was handed to a different computer")
	}
}

// Only a 4xx on the FIRST attempt returns the hold. An unclear answer keeps
// it open; a retry with the same job ID that answers 2xx marks it placed.
func TestPlaceOrder_RefusedVersusUnknown(t *testing.T) {
	b, esc, fp, _ := setup(t)
	fp.err = &RefusedError{Status: 409, Reason: "node cannot take this job now: offline"}
	if _, err := b.PlaceOrder(context.Background(), order(time.Hour)); !errors.Is(err, ErrPlaceRefused) {
		t.Fatalf("refused = %v", err)
	}
	ratEq(t, "buyer after refusal", esc.Balance("buyer"), "1")

	fp.err = errors.New("context deadline exceeded")
	j, err := b.PlaceOrder(context.Background(), order(time.Hour))
	if !errors.Is(err, ErrPlacementUnknown) || j.State != StatePlacing {
		t.Fatalf("timeout = %v, state %s; want unknown, placing", err, j.State)
	}
	ratEq(t, "buyer while unknown", esc.Balance("buyer"), "0.9994")

	fp.err = nil
	b.RetryPlacing(context.Background())
	got, _ := b.Job(j.JobID)
	if got.State != StatePlaced {
		t.Errorf("after retry: %s, want placed", got.State)
	}
	if last := fp.ids[len(fp.ids)-1]; last != j.JobID {
		t.Errorf("retry sent job ID %s, want the same %s", last, j.JobID)
	}
	if !esc.Conserved() {
		t.Error("money not conserved")
	}
}

// The reviewer's case: the coordinator saved the job and lost the answer;
// the retry gets a 409 because the computer has not listed itself again.
// The hold must stay open, and the computer's later report must pay.
func TestRetry_409KeepsHoldAndReportPays(t *testing.T) {
	b, esc, fp, c := setup(t)
	fp.err = errors.New("connection reset by peer")
	j, _ := b.PlaceOrder(context.Background(), order(time.Hour))
	fp.err = &RefusedError{Status: 409, Reason: "node cannot take this job now: node has not listed itself since the coordinator started"}
	b.RetryPlacing(context.Background())
	if got, _ := b.Job(j.JobID); got.State != StatePlacing || got.Attempts != 2 {
		t.Fatalf("after a 409 on the retry: %s, %d failed attempts; want placing, 2", got.State, got.Attempts)
	}
	ratEq(t, "buyer while unknown", esc.Balance("buyer"), "0.9994")

	handed := c.at(5 * time.Minute)
	handOff(t, b, j.JobID, handed) // the computer listed again and got the saved job
	if got, _ := b.Job(j.JobID); got.State != StatePlaced {
		t.Errorf("after hand-off: %s, want placed", got.State)
	}
	b.RetryPlacing(context.Background()) // a placed job is not retried or canceled
	if err := b.OnReport(context.Background(), observed(j.JobID, handed, 30*time.Minute, 0, handed, handed.Add(30*time.Minute))); err != nil {
		t.Fatal(err)
	}
	ratEq(t, "producer", esc.Balance("producer"), "0.0003")
}

// After MaxPlaceAttempts failed attempts the job is canceled and the hold
// returned; from then on it is never handed out, even when the coordinator
// offers it to the computer through the relay.
func TestRetry_CanceledAfterLastAttemptNeverHandedOut(t *testing.T) {
	b, esc, fp, c := setup(t)
	b.MaxPlaceAttempts = 3
	fp.err = errors.New("timeout")
	j, _ := b.PlaceOrder(context.Background(), order(time.Hour)) // attempt 1
	fp.err = &RefusedError{Status: 409, Reason: "node has not listed itself"}
	b.RetryPlacing(context.Background()) // attempt 2
	if got, _ := b.Job(j.JobID); got.State != StatePlacing {
		t.Fatalf("after 2 of 3: %s, want placing", got.State)
	}
	b.RetryPlacing(context.Background()) // attempt 3: canceled
	got, _ := b.Job(j.JobID)
	if got.State != StateRefunded || got.Reason != ReasonCanceled {
		t.Fatalf("after 3 of 3: %s (%s), want refunded (canceled)", got.State, got.Reason)
	}
	ratEq(t, "buyer", esc.Balance("buyer"), "1")
	sent := len(fp.ids)
	b.RetryPlacing(context.Background())
	if len(fp.ids) != sent {
		t.Error("a canceled job was retried")
	}

	// SoHoLINK had saved it after all and offers it to the computer, beside
	// an open paid job and a job Cloudy does not know.
	fp.err = nil
	open, err := b.PlaceOrder(context.Background(), order(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	up := &offering{jobs: []employment.Assignment{{JobID: j.JobID, NodeID: identity.NodeID(node)},
		{JobID: open.JobID, NodeID: identity.NodeID(node)}, {JobID: "unknown-job", NodeID: identity.NodeID(node)}}}
	r := &noderelay.Relay{Upstream: up, Now: c.now}
	b.Attach(r, nil)
	if err := r.Enroll(context.Background(), identity.NodeID(node), make([]byte, 32)); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		asgs, err := r.PollJobs(context.Background(), identity.NodeID(node))
		if err != nil {
			t.Fatal(err)
		}
		if len(asgs) != 1 || asgs[0].JobID != open.JobID {
			t.Errorf("poll %d handed out %+v; want only the open paid job", i, asgs)
		}
		c.add(time.Hour)
	}
}

// offering is an upstream coordinator that offers a fixed list of jobs.
type offering struct {
	coordinator.Coordinator
	jobs []employment.Assignment
}

func (o *offering) PollJobs(context.Context, identity.NodeID) ([]employment.Assignment, error) {
	return o.jobs, nil
}

// Cancel and hand-off are one step: run them against each other many times;
// a job is always either handed out (and still held) or canceled (and never
// handed out), never both.
func TestCancelAndHandOffNeverBoth(t *testing.T) {
	for i := 0; i < 200; i++ {
		b, esc, fp, c := setup(t)
		b.MaxPlaceAttempts = 2
		fp.err = errors.New("timeout")
		j, _ := b.PlaceOrder(context.Background(), order(time.Hour)) // 1 of 2
		var handed bool
		var wg sync.WaitGroup
		wg.Add(2)
		go func() { defer wg.Done(); b.RetryPlacing(context.Background()) }() // 2 of 2: cancel
		go func() { defer wg.Done(); handed = b.ClaimHandOff(node, j.JobID, c.now()) }()
		wg.Wait()
		got, _ := b.Job(j.JobID)
		_, held := esc.Held(j.JobID)
		switch {
		case handed && (got.State != StatePlaced || !held):
			t.Fatalf("run %d: handed out but %s, held %v", i, got.State, held)
		case !handed && (got.State != StateRefunded || held):
			t.Fatalf("run %d: not handed out but %s, held %v", i, got.State, held)
		}
		if b.ClaimHandOff(node, j.JobID, c.now()) != handed {
			t.Fatalf("run %d: a second hand-off answered differently", i)
		}
	}
}

// A report can arrive while placement is still unknown (the coordinator did
// place it); it settles the job instead of being ignored.
func TestPaidJob_ReportWhilePlacementUnknown(t *testing.T) {
	b, esc, fp, c := setup(t)
	fp.err = errors.New("connection reset")
	j, _ := b.PlaceOrder(context.Background(), order(time.Hour))
	start := c.now()
	if err := b.OnReport(context.Background(), observed(j.JobID, start, 30*time.Minute, 0, start, start.Add(30*time.Minute))); err != nil {
		t.Fatal(err)
	}
	ratEq(t, "producer", esc.Balance("producer"), "0.0003")
	fp.err = nil
	b.RetryPlacing(context.Background()) // must not reopen a settled job
	if got, _ := b.Job(j.JobID); got.State != StateSettled {
		t.Errorf("after retry: %s, want settled", got.State)
	}
}

// The buyer's context cannot cancel the coordinator call.
func TestPlaceOrder_BuyerCannotCancelPlacement(t *testing.T) {
	b, _, fp, _ := setup(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := b.PlaceOrder(ctx, order(time.Hour)); err != nil {
		t.Fatalf("place with a cancelled buyer context = %v", err)
	}
	if fp.ctxs[0].Err() != nil {
		t.Error("the coordinator call ran on a context the buyer cancelled")
	}
}

// Two limits. Not handed out: canceled HandOffLimit after the order, and
// never handed out afterwards. Handed out: the limit is the hand-off plus the
// maximum run time plus the grace.
func TestExpireHolds_TwoLimits(t *testing.T) {
	b, esc, fp, c := setup(t)
	waiting, _ := b.PlaceOrder(context.Background(), order(2*time.Hour))
	fp.err = errors.New("timeout")
	unknown, _ := b.PlaceOrder(context.Background(), order(2*time.Hour))
	fp.err = nil
	late, _ := b.PlaceOrder(context.Background(), order(2*time.Hour))
	handOff(t, b, late.JobID, c.at(50*time.Minute))

	c.add(DefaultHandOffLimit + time.Second)
	if n := b.ExpireHolds(); n != 2 {
		t.Errorf("expired %d at the hand-off limit, want 2", n)
	}
	for _, id := range []string{waiting.JobID, unknown.JobID} {
		if got, _ := b.Job(id); got.State != StateRefunded || got.Reason != ReasonNotHandedOut {
			t.Errorf("job %s = %s (%s); want refunded, not handed out", id, got.State, got.Reason)
		}
		if b.ClaimHandOff(node, id, c.now()) {
			t.Errorf("job %s canceled at the hand-off limit was handed out", id)
		}
	}
	// The handed-out job's limit is 50m + 2h + 1h grace, not the order + 3h.
	c.t = c.at(50*time.Minute + 2*time.Hour + DefaultHoldGrace - time.Second)
	if n := b.ExpireHolds(); n != 0 {
		t.Errorf("expired %d before the handed-out limit", n)
	}
	c.add(2 * time.Second)
	if n := b.ExpireHolds(); n != 1 {
		t.Errorf("expired %d at the handed-out limit, want 1", n)
	}
	if got, _ := b.Job(late.JobID); got.Reason != ReasonExpired {
		t.Errorf("handed-out job reason = %q", got.Reason)
	}
	ratEq(t, "buyer", esc.Balance("buyer"), "1")
	// A late report for an expired job pays nothing.
	_ = b.OnReport(context.Background(), observed(late.JobID, t0, time.Minute, 0, t0, t0.Add(time.Minute)))
	ratEq(t, "producer", esc.Balance("producer"), "0")
}

// The reviewer's case: 2-hour maximum, handed out 70 minutes after the order,
// runs the full 2 hours. It reports after order + 2h + grace would have
// passed under a limit counted from the order, and must still be paid.
func TestExpireHolds_LateHandOffStillPaid(t *testing.T) {
	b, esc, _, c := setup(t)
	b.HandOffLimit = 2 * time.Hour
	b.HoldGrace = 10 * time.Minute
	j, _ := b.PlaceOrder(context.Background(), order(2*time.Hour))
	handed := c.at(70 * time.Minute)
	handOff(t, b, j.JobID, handed)
	c.t = handed.Add(2*time.Hour + time.Minute) // order + 3h11m: past order + 2h10m
	if n := b.ExpireHolds(); n != 0 {
		t.Fatalf("expired %d; a handed-out job's limit counts from the hand-off", n)
	}
	if err := b.OnReport(context.Background(), observed(j.JobID, handed, 2*time.Hour, 0, handed, handed.Add(2*time.Hour+time.Second))); err != nil {
		t.Fatal(err)
	}
	ratEq(t, "producer", esc.Balance("producer"), "0.0012")
}

func TestPlaceOrder_Refusals(t *testing.T) {
	b, esc, fp, _ := setup(t)
	own := order(time.Hour)
	own.Buyer = "producer"
	if _, err := b.PlaceOrder(context.Background(), own); !errors.Is(err, ErrOwnComputer) {
		t.Errorf("own computer = %v", err)
	}
	noOffer := order(time.Hour)
	noOffer.Work.NodeID = "9a8b7c6d-5e4f-4a3b-8c2d-1e0f9a8b7c6d"
	if _, err := b.PlaceOrder(context.Background(), noOffer); !errors.Is(err, ErrNoOffer) {
		t.Errorf("no offer = %v", err)
	}
	if _, err := b.PlaceOrder(context.Background(), order(0)); !errors.Is(err, ErrBadOrder) {
		t.Errorf("zero max run = %v", err)
	}
	if _, err := b.PlaceOrder(context.Background(), order(10000*time.Hour)); !errors.Is(err, escrow.ErrInsufficientFunds) {
		t.Errorf("hold above balance = %v", err)
	}
	if len(fp.ids) != 0 {
		t.Errorf("a refused order reached the coordinator: %v", fp.ids)
	}
	ratEq(t, "buyer", esc.Balance("buyer"), "1")
}

func TestOffer_ChangeIsNotRetroactive(t *testing.T) {
	b, _, _, c := setup(t)
	j, _ := b.PlaceOrder(context.Background(), order(time.Hour))
	if err := b.SetOffer(Offer{NodeID: node, Producer: "producer", Terms: terms(t, 10000)}); err != nil {
		t.Fatal(err)
	}
	start := c.now()
	handOff(t, b, j.JobID, start)
	_ = b.OnReport(context.Background(), observed(j.JobID, start, time.Hour, 0, start, start.Add(time.Hour)))
	got, _ := b.Job(j.JobID)
	ratEq(t, "paid at the old price", got.Paid, "0.0006")
	est, _ := b.Estimate(node, time.Hour)
	ratEq(t, "new estimate", est, "0.0012")
}

// Attach sets all three relay hooks; settlement errors reach onErr.
func TestAttach_SetsAllHooksAndReportsErrors(t *testing.T) {
	b, _, _, c := setup(t)
	var errs []error
	r := &noderelay.Relay{}
	b.Attach(r, func(err error) { errs = append(errs, err) })
	if r.OnHandOff == nil || r.OnReport == nil || r.OnDecline == nil {
		t.Fatal("Attach left a hook unset")
	}
	j, _ := b.PlaceOrder(context.Background(), order(time.Hour))
	if !r.OnHandOff(identity.NodeID(node), j.JobID, c.now()) {
		t.Error("OnHandOff refused an open job")
	}
	obs := observed(j.JobID, c.now(), time.Minute, 0, c.now(), c.now().Add(time.Minute))
	obs.Report.NodeID = "9a8b7c6d-5e4f-4a3b-8c2d-1e0f9a8b7c6d"
	r.OnReport(context.Background(), obs)
	if len(errs) != 1 || !errors.Is(errs[0], ErrWrongNode) {
		t.Errorf("errors = %v; want one wrong-node error", errs)
	}
}

// The placer sends the job ID and the work only, under the operator
// credential; 201 or 200 echoing the ID is success, a 4xx is a refusal, and
// anything else is unknown.
func TestPlaceViaOrchestrator(t *testing.T) {
	var body map[string]any
	var hdr, path string
	status, reply := http.StatusCreated, ""
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path, hdr = r.Method+" "+r.URL.Path, r.Header.Get("X-Test-Operator")
		_ = json.NewDecoder(r.Body).Decode(&body)
		w.WriteHeader(status)
		_, _ = w.Write([]byte(reply))
	}))
	defer srv.Close()
	place := PlaceViaOrchestrator(srv.URL, func(r *http.Request) error { r.Header.Set("X-Test-Operator", "cred"); return nil })
	const id = "0b6c0b4e-2d4f-4a8e-9f3a-1c2d3e4f5a6b"

	reply = `{"job_id":"` + id + `","node_id":"` + node + `"}`
	if err := place(context.Background(), id, order(time.Hour).Work); err != nil {
		t.Fatalf("201 = %v", err)
	}
	if path != "POST /operators/jobs" || hdr != "cred" || body["job_id"] != id {
		t.Errorf("request = %s, credential %q, job_id %v", path, hdr, body["job_id"])
	}
	want := map[string]bool{"job_id": true, "node_id": true, "workload_type": true, "container_image": true, "cpu_cores": true, "ram_mb": true, "storage_gb": true, "gpu_required": true}
	for k := range body {
		if !want[k] {
			t.Errorf("unexpected field %q sent to the coordinator", k)
		}
	}
	status = http.StatusOK
	if err := place(context.Background(), id, order(time.Hour).Work); err != nil {
		t.Errorf("200 (already placed) = %v", err)
	}

	var refused *RefusedError
	status, reply = http.StatusConflict, `{"error":"node cannot take this job now: offline"}`
	if err := place(context.Background(), id, order(time.Hour).Work); !errors.As(err, &refused) || refused.Reason != "node cannot take this job now: offline" {
		t.Errorf("409 = %v; want a RefusedError with the reason", err)
	}
	for _, c := range []struct {
		status int
		reply  string
	}{{http.StatusBadGateway, "upstream down"}, {http.StatusCreated, `{}`}, {http.StatusCreated, `{"job_id":"other"}`}} {
		status, reply = c.status, c.reply
		err := place(context.Background(), id, order(time.Hour).Work)
		if err == nil || errors.As(err, &refused) {
			t.Errorf("%d %s = %v; want an unknown (non-refusal) error", c.status, c.reply, err)
		}
	}
}

// A job Cloudy does not know is never handed out: after a cloudyd restart
// (jobs live in memory) it may be a job that was canceled or whose hold is
// gone, and running it would be work nobody pays for (#59 review, point 1).
func TestClaimHandOff_UnknownJobRefused(t *testing.T) {
	b, _, _, c := setup(t)
	if b.ClaimHandOff(node, "0b6c0b4e-2d4f-4a8e-9f3a-1c2d3e4f5a6b", c.now()) {
		t.Error("a job Cloudy does not know was handed out")
	}
}

// The buyer signs the most they accept to have held. If the producer raised
// the price since the estimate, the order is refused and nothing is held
// (#59 review, point 2; decision 0003).
func TestPlaceOrder_PriceAboveBuyersMaximum(t *testing.T) {
	b, esc, fp, _ := setup(t)
	saw, _ := b.Estimate(node, time.Hour) // 3/5000
	if err := b.SetOffer(Offer{NodeID: node, Producer: "producer", Terms: terms(t, 10000)}); err != nil {
		t.Fatal(err) // the producer doubles the price
	}
	o := order(time.Hour)
	o.MaxAmount = saw
	if _, err := b.PlaceOrder(context.Background(), o); !errors.Is(err, ErrPriceAbove) {
		t.Errorf("order after a price rise = %v; want ErrPriceAbove", err)
	}
	if len(fp.ids) != 0 {
		t.Error("an order above the buyer's maximum reached the coordinator")
	}
	ratEq(t, "buyer", esc.Balance("buyer"), "1")

	o.MaxAmount = nil
	if _, err := b.PlaceOrder(context.Background(), o); !errors.Is(err, ErrBadOrder) {
		t.Errorf("order with no maximum = %v; want ErrBadOrder", err)
	}
	o.MaxAmount = rat("3/2500") // exactly the new price
	if j, err := b.PlaceOrder(context.Background(), o); err != nil || j.Held.Cmp(rat("3/2500")) != 0 {
		t.Errorf("order at exactly the maximum = %v, %v; want placed", j, err)
	}
}
