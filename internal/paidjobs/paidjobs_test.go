package paidjobs

import (
	"context"
	"encoding/json"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/NTARI-RAND/sohocloud-protocol/employment"
	"github.com/NTARI-RAND/sohocloud-protocol/identity"

	"github.com/NTARI-RAND/Cloudy/internal/escrow"
	"github.com/NTARI-RAND/Cloudy/internal/pricing"
)

const node = "3f2b8c1e-6a4d-4b7e-9c1f-0a2b3c4d5e6f"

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
	got []PlaceRequest
	err error
	n   int
}

func (f *fakePlacer) place(_ context.Context, req PlaceRequest) (string, error) {
	f.got = append(f.got, req)
	if f.err != nil {
		return "", f.err
	}
	f.n++
	return "job-" + string(rune('0'+f.n)), nil
}

func setup(t *testing.T) (*Service, *escrow.Escrow, *fakePlacer) {
	t.Helper()
	esc := escrow.New()
	if err := esc.SeedTestBalance("buyer", rat("1")); err != nil {
		t.Fatal(err)
	}
	fp := &fakePlacer{}
	b := NewService(esc, fp.place)
	if err := b.SetOffer(Offer{NodeID: node, Producer: "producer", Terms: terms(t, 0)}); err != nil {
		t.Fatal(err)
	}
	return b, esc, fp
}

func order(maxRun time.Duration) Order {
	return Order{Buyer: "buyer", MaxRun: maxRun, Work: PlaceRequest{NodeID: node, WorkloadType: "batch_compute",
		ContainerImage: "img@sha256:00", CPUCores: 1, RAMMB: 512}}
}

func report(jobID string, run time.Duration, exit int) employment.JobReport {
	start := time.Date(2027, 1, 5, 9, 0, 0, 0, time.UTC)
	return employment.JobReport{JobID: jobID, NodeID: identity.NodeID(node), ExitCode: exit,
		StartedAt: start, FinishedAt: start.Add(run)}
}

// The whole flow: hold the maximum, run 30 minutes of a 1-hour maximum, pay
// the producer exactly half and return the rest.
func TestPaidJob_HoldRunSettle(t *testing.T) {
	b, esc, fp := setup(t)
	j, err := b.PlaceOrder(context.Background(), order(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	ratEq(t, "held", j.Held, "0.0006")
	ratEq(t, "buyer available after hold", esc.Balance("buyer"), "0.9994")
	if len(fp.got) != 1 || fp.got[0].NodeID != node || fp.got[0].ContainerImage != "img@sha256:00" {
		t.Errorf("placed = %+v", fp.got)
	}

	if err := b.OnReport(context.Background(), report(j.JobID, 30*time.Minute, 0)); err != nil {
		t.Fatal(err)
	}
	got, _ := b.Job(j.JobID)
	if got.State != StateSettled || got.Millis != 1_800_000 {
		t.Errorf("job = %s, %d ms", got.State, got.Millis)
	}
	ratEq(t, "paid", got.Paid, "0.0003")
	ratEq(t, "returned", got.Returned, "0.0003")
	ratEq(t, "producer", esc.Balance("producer"), "0.0003")
	ratEq(t, "buyer", esc.Balance("buyer"), "0.9997")
	if !esc.Conserved() {
		t.Error("money not conserved")
	}

	// A repeated report changes nothing.
	if err := b.OnReport(context.Background(), report(j.JobID, 30*time.Minute, 0)); err != nil {
		t.Fatal(err)
	}
	ratEq(t, "producer after repeat", esc.Balance("producer"), "0.0003")
}

// A job that reports longer than its maximum is paid at the maximum.
func TestPaidJob_OverrunCappedAtHold(t *testing.T) {
	b, esc, _ := setup(t)
	j, _ := b.PlaceOrder(context.Background(), order(time.Hour))
	if err := b.OnReport(context.Background(), report(j.JobID, 3*time.Hour, 0)); err != nil {
		t.Fatal(err)
	}
	got, _ := b.Job(j.JobID)
	ratEq(t, "owed", got.Owed, "0.0018")
	ratEq(t, "paid", got.Paid, "0.0006")
	ratEq(t, "buyer", esc.Balance("buyer"), "0.9994")
}

func TestPaidJob_FailedJobRefunded(t *testing.T) {
	b, esc, _ := setup(t)
	j, _ := b.PlaceOrder(context.Background(), order(time.Hour))
	if err := b.OnReport(context.Background(), report(j.JobID, 10*time.Minute, 1)); err != nil {
		t.Fatal(err)
	}
	got, _ := b.Job(j.JobID)
	if got.State != StateRefunded {
		t.Errorf("state = %s", got.State)
	}
	ratEq(t, "buyer", esc.Balance("buyer"), "1")
	ratEq(t, "producer", esc.Balance("producer"), "0")
}

func TestPaidJob_WrongNodeRefused(t *testing.T) {
	b, esc, _ := setup(t)
	j, _ := b.PlaceOrder(context.Background(), order(time.Hour))
	rep := report(j.JobID, time.Minute, 0)
	rep.NodeID = "9a8b7c6d-5e4f-4a3b-8c2d-1e0f9a8b7c6d"
	if err := b.OnReport(context.Background(), rep); !errors.Is(err, ErrWrongNode) {
		t.Errorf("wrong node = %v", err)
	}
	if held, open := esc.Held(j.OrderID); !open || held.Cmp(rat("0.0006")) != 0 {
		t.Error("a report from the wrong computer touched the hold")
	}
}

func TestPaidJob_PlaceFailureReturnsHold(t *testing.T) {
	b, esc, fp := setup(t)
	fp.err = errors.New("409 node is offline")
	if _, err := b.PlaceOrder(context.Background(), order(time.Hour)); !errors.Is(err, ErrPlaceFailed) {
		t.Fatalf("place failure = %v", err)
	}
	ratEq(t, "buyer", esc.Balance("buyer"), "1")
	if !esc.Conserved() {
		t.Error("money not conserved")
	}
}

func TestPlaceOrder_Refusals(t *testing.T) {
	b, esc, fp := setup(t)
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
	if len(fp.got) != 0 {
		t.Errorf("a refused order reached the coordinator: %+v", fp.got)
	}
	ratEq(t, "buyer", esc.Balance("buyer"), "1")
}

// A new offer applies to later orders only.
func TestOffer_ChangeIsNotRetroactive(t *testing.T) {
	b, _, _ := setup(t)
	j, _ := b.PlaceOrder(context.Background(), order(time.Hour))
	if err := b.SetOffer(Offer{NodeID: node, Producer: "producer", Terms: terms(t, 10000)}); err != nil { // +100%
		t.Fatal(err)
	}
	_ = b.OnReport(context.Background(), report(j.JobID, time.Hour, 0))
	got, _ := b.Job(j.JobID)
	ratEq(t, "paid at the old price", got.Paid, "0.0006")
	est, _ := b.Estimate(node, time.Hour)
	ratEq(t, "new estimate", est, "0.0012")
}

func TestOnReport_IgnoresUnknownJobs(t *testing.T) {
	b, _, _ := setup(t)
	if err := b.OnReport(context.Background(), report("someone-elses-job", time.Minute, 0)); err != nil {
		t.Errorf("unknown job = %v", err)
	}
}

// The placer sends the computer and the work only, under the operator
// credential, and reads the coordinator's job ID.
func TestPlaceViaOrchestrator(t *testing.T) {
	var body map[string]any
	var hdr, path string
	status := http.StatusCreated
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path, hdr = r.Method+" "+r.URL.Path, r.Header.Get("X-Test-Operator")
		_ = json.NewDecoder(r.Body).Decode(&body)
		w.WriteHeader(status)
		if status == http.StatusCreated {
			_, _ = w.Write([]byte(`{"job_id":"j-1","node_id":"` + node + `"}`))
		} else {
			_, _ = w.Write([]byte(`{"error":"node cannot take this job now: offline"}`))
		}
	}))
	defer srv.Close()
	place := PlaceViaOrchestrator(srv.URL, func(r *http.Request) error { r.Header.Set("X-Test-Operator", "cred"); return nil })

	id, err := place(context.Background(), order(time.Hour).Work)
	if err != nil || id != "j-1" {
		t.Fatalf("place = %q, %v", id, err)
	}
	if path != "POST /operators/jobs" || hdr != "cred" {
		t.Errorf("request = %s, credential %q", path, hdr)
	}
	want := map[string]bool{"node_id": true, "workload_type": true, "container_image": true, "cpu_cores": true, "ram_mb": true, "storage_gb": true, "gpu_required": true}
	if len(body) != len(want) {
		t.Errorf("body fields = %v", body)
	}
	for k := range body {
		if !want[k] {
			t.Errorf("unexpected field %q sent to the coordinator", k)
		}
	}

	status = http.StatusConflict
	if _, err := place(context.Background(), order(time.Hour).Work); err == nil {
		t.Error("409 treated as placed")
	}
}

// A declined job returns the whole hold; a decline from another computer
// changes nothing, and a later report for the closed job is ignored.
func TestPaidJob_DeclineRefunds(t *testing.T) {
	b, esc, _ := setup(t)
	j, _ := b.PlaceOrder(context.Background(), order(time.Hour))
	wrong := employment.Decline{JobID: j.JobID, NodeID: "9a8b7c6d-5e4f-4a3b-8c2d-1e0f9a8b7c6d", Reason: "capacity"}
	if err := b.OnDecline(context.Background(), wrong); !errors.Is(err, ErrWrongNode) {
		t.Errorf("decline from another computer = %v", err)
	}
	if err := b.OnDecline(context.Background(), employment.Decline{JobID: j.JobID, NodeID: identity.NodeID(node), Reason: "capacity"}); err != nil {
		t.Fatal(err)
	}
	got, _ := b.Job(j.JobID)
	if got.State != StateRefunded {
		t.Errorf("state = %s", got.State)
	}
	ratEq(t, "buyer", esc.Balance("buyer"), "1")
	_ = b.OnReport(context.Background(), report(j.JobID, time.Hour, 0))
	ratEq(t, "producer after a late report", esc.Balance("producer"), "0")
	if !esc.Conserved() {
		t.Error("money not conserved")
	}
}
