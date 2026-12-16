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
	return Order{Buyer: "buyer", MaxRun: maxRun, Work: PlaceRequest{NodeID: node, WorkloadType: "batch_compute",
		ContainerImage: "img@sha256:00", CPUCores: 1, RAMMB: 512}}
}

// observed builds a report the relay saw: handed out at handed, run from
// start for run, arriving at received.
func observed(jobID string, start time.Time, run time.Duration, exit int, handed, received time.Time) noderelay.ObservedReport {
	return noderelay.ObservedReport{
		Report:      employment.JobReport{JobID: jobID, NodeID: identity.NodeID(node), ExitCode: exit, StartedAt: start, FinishedAt: start.Add(run)},
		FirstHanded: handed, Received: received,
	}
}

// The whole flow: hold the maximum, run 30 minutes of a 1-hour maximum, pay
// the producer exactly half and return the rest.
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

	start := c.at(time.Minute)
	c.add(time.Hour)
	if err := b.OnReport(context.Background(), observed(j.JobID, start, 30*time.Minute, 0, start, c.now())); err != nil {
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
	_ = b.OnReport(context.Background(), observed(j.JobID, start, 30*time.Minute, 0, start, c.now()))
	ratEq(t, "producer after repeat", esc.Balance("producer"), "0.0003")
}

// A computer cannot collect for time it did not run: a start before the
// relay handed out the job, or a finish after the report arrived, is cut back
// to what Cloudy saw.
func TestPaidJob_BackdatedReportIsBounded(t *testing.T) {
	b, esc, _, c := setup(t)
	j, _ := b.PlaceOrder(context.Background(), order(time.Hour))
	handed := c.at(10 * time.Minute)
	received := handed.Add(time.Second) // the job really took one second
	backdated := handed.Add(-50 * time.Minute)
	if err := b.OnReport(context.Background(), observed(j.JobID, backdated, 2*time.Hour, 0, handed, received)); err != nil {
		t.Fatal(err)
	}
	got, _ := b.Job(j.JobID)
	if got.Millis != 1000 {
		t.Errorf("bounded run = %d ms, want 1000", got.Millis)
	}
	if got.Paid.Cmp(got.Held) >= 0 {
		t.Errorf("backdated report collected the whole hold: paid %s of %s", got.Paid.RatString(), got.Held.RatString())
	}
	ratEq(t, "paid for one second", esc.Balance("producer"), "1/6000000")

	// Without a relay hand-off time (e.g. the relay restarted), the start is
	// still no earlier than when Cloudy placed the job.
	j2, _ := b.PlaceOrder(context.Background(), order(time.Hour))
	placed := c.now()
	if err := b.OnReport(context.Background(), observed(j2.JobID, placed.Add(-24*time.Hour), 24*time.Hour+time.Second, 0, time.Time{}, placed.Add(time.Second))); err != nil {
		t.Fatal(err)
	}
	if got, _ := b.Job(j2.JobID); got.Millis != 1000 {
		t.Errorf("bounded by placement = %d ms, want 1000", got.Millis)
	}
}

// A report that finishes before it starts closes the job at zero cost
// instead of leaving the hold open.
func TestPaidJob_FinishBeforeStartClosesAtZero(t *testing.T) {
	b, esc, _, c := setup(t)
	j, _ := b.PlaceOrder(context.Background(), order(time.Hour))
	start := c.at(10 * time.Minute)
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
}

// Only a clear refusal returns the hold. An unclear answer keeps it open;
// a retry with the same job ID then learns the job was placed.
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

// Every hold closes: with no report by the time limit, the whole hold goes
// back to the buyer (computer offline before running, or stopped mid-run).
func TestExpireHolds(t *testing.T) {
	b, esc, fp, c := setup(t)
	placed, _ := b.PlaceOrder(context.Background(), order(time.Hour))
	fp.err = errors.New("timeout")
	unknown, _ := b.PlaceOrder(context.Background(), order(time.Hour))

	c.add(time.Hour + DefaultHoldGrace - time.Second)
	if n := b.ExpireHolds(); n != 0 {
		t.Errorf("expired %d before the limit", n)
	}
	c.add(2 * time.Second)
	if n := b.ExpireHolds(); n != 2 {
		t.Errorf("expired %d, want 2", n)
	}
	for _, id := range []string{placed.JobID, unknown.JobID} {
		if got, _ := b.Job(id); got.State != StateRefunded || got.Reason != ReasonExpired {
			t.Errorf("job %s = %s (%s)", id, got.State, got.Reason)
		}
	}
	ratEq(t, "buyer", esc.Balance("buyer"), "1")
	// A late report for an expired job pays nothing.
	_ = b.OnReport(context.Background(), observed(placed.JobID, t0, time.Minute, 0, t0, t0.Add(time.Minute)))
	ratEq(t, "producer", esc.Balance("producer"), "0")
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
	_ = b.OnReport(context.Background(), observed(j.JobID, start, time.Hour, 0, start, start.Add(time.Hour)))
	got, _ := b.Job(j.JobID)
	ratEq(t, "paid at the old price", got.Paid, "0.0006")
	est, _ := b.Estimate(node, time.Hour)
	ratEq(t, "new estimate", est, "0.0012")
}

// The hooks fit the relay's fields and pass settlement errors on.
func TestHooks_FitRelayAndReportErrors(t *testing.T) {
	b, _, _, c := setup(t)
	var errs []error
	onReport, onDecline := b.Hooks(func(err error) { errs = append(errs, err) })
	r := noderelay.Relay{OnReport: onReport, OnDecline: onDecline}
	j, _ := b.PlaceOrder(context.Background(), order(time.Hour))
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
