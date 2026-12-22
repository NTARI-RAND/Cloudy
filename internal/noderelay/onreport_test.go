package noderelay

import (
	"context"
	"testing"
	"time"

	"github.com/NTARI-RAND/sohocloud-protocol/employment"
	"github.com/NTARI-RAND/sohocloud-protocol/identity"
)

// failingReports is an upstream that refuses every report.
type failingReports struct{ *orchestrator }

func (failingReports) ReportJob(context.Context, employment.JobReport) error { return errRejected }

// The report hook runs once per report, only after the signature verified
// and the orchestrator accepted it.
func TestOnReport_AfterVerifiedAcceptedReportsOnly(t *testing.T) {
	const node identity.NodeID = "3f2b8c1e-6a4d-4b7e-9c1f-0a2b3c4d5e6f"
	pub, priv := key(t)
	orch := newOrchestrator(t)
	orch.keys[node] = pub
	var got []string
	r := &Relay{Upstream: orch, OnReport: func(_ context.Context, obs ObservedReport) { got = append(got, obs.Report.JobID) }}
	ctx := context.Background()
	if err := r.Enroll(ctx, node, pub); err != nil {
		t.Fatal(err)
	}
	start := time.Now().UTC()
	rep := employment.JobReport{JobID: "j-1", NodeID: node, StartedAt: start, FinishedAt: start.Add(time.Second)}
	rep.Sign(priv)
	if err := r.ReportJob(ctx, rep); err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0] != "j-1" {
		t.Fatalf("hook calls = %v; want one for j-1", got)
	}

	forged := rep
	forged.JobID = "j-2" // signature no longer matches
	if err := r.ReportJob(ctx, forged); err == nil {
		t.Fatal("forged report accepted")
	}
	r.Upstream = failingReports{orch}
	rep3 := employment.JobReport{JobID: "j-3", NodeID: node, StartedAt: start, FinishedAt: start.Add(time.Second)}
	rep3.Sign(priv)
	if err := r.ReportJob(ctx, rep3); err == nil {
		t.Fatal("report refused upstream was accepted")
	}
	if len(got) != 1 {
		t.Errorf("hook ran for a forged or refused report: %v", got)
	}
}

// The decline hook runs only after the decline verified and was accepted.
func TestOnDecline_AfterVerifiedAcceptedDeclinesOnly(t *testing.T) {
	const node identity.NodeID = "3f2b8c1e-6a4d-4b7e-9c1f-0a2b3c4d5e6f"
	pub, priv := key(t)
	orch := newOrchestrator(t)
	orch.keys[node] = pub
	var got []string
	r := &Relay{Upstream: orch, OnDecline: func(_ context.Context, d employment.Decline) { got = append(got, d.JobID) }}
	ctx := context.Background()
	if err := r.Enroll(ctx, node, pub); err != nil {
		t.Fatal(err)
	}
	d := employment.Decline{JobID: "j-1", NodeID: node, Reason: "capacity", DeclinedAt: time.Now().UTC()}
	d.Sign(priv)
	if err := r.Decline(ctx, d); err != nil {
		t.Fatal(err)
	}
	forged := d
	forged.JobID = "j-2"
	if err := r.Decline(ctx, forged); err == nil {
		t.Fatal("forged decline accepted")
	}
	if len(got) != 1 || got[0] != "j-1" {
		t.Errorf("hook calls = %v; want one for j-1", got)
	}
}

// With the report, the relay passes when it first handed the job to the node
// and when the report arrived, by its own clock.
func TestOnReport_CarriesRelayTimes(t *testing.T) {
	const node identity.NodeID = "3f2b8c1e-6a4d-4b7e-9c1f-0a2b3c4d5e6f"
	pub, priv := key(t)
	orch := newOrchestrator(t)
	orch.keys[node] = pub
	orch.queue[node] = []employment.Assignment{{JobID: "j-1", NodeID: node}}
	clock := time.Date(2027, 1, 5, 9, 0, 0, 0, time.UTC)
	var got ObservedReport
	r := &Relay{Upstream: orch, Now: func() time.Time { return clock }, OnReport: func(_ context.Context, obs ObservedReport) { got = obs }}
	ctx := context.Background()
	if err := r.Enroll(ctx, node, pub); err != nil {
		t.Fatal(err)
	}
	handed := clock
	if _, err := r.PollJobs(ctx, node); err != nil {
		t.Fatal(err)
	}
	clock = clock.Add(time.Minute)
	if _, err := r.PollJobs(ctx, node); err != nil { // a second hand-off keeps the first time
		t.Fatal(err)
	}
	clock = clock.Add(time.Hour)
	rep := employment.JobReport{JobID: "j-1", NodeID: node, StartedAt: handed.Add(-time.Hour), FinishedAt: clock}
	rep.Sign(priv)
	if err := r.ReportJob(ctx, rep); err != nil {
		t.Fatal(err)
	}
	if !got.FirstHanded.Equal(handed) || !got.Received.Equal(clock) {
		t.Errorf("observed = handed %v, received %v; want %v, %v", got.FirstHanded, got.Received, handed, clock)
	}
}

// OnHandOff decides each hand-out: a refused job never reaches the node, on
// any poll, and gets no hand-off time; an allowed one is handed out with the
// relay's clock.
func TestOnHandOff_RefusedJobNeverHandedOut(t *testing.T) {
	const node identity.NodeID = "3f2b8c1e-6a4d-4b7e-9c1f-0a2b3c4d5e6f"
	pub, priv := key(t)
	orch := newOrchestrator(t)
	orch.keys[node] = pub
	orch.queue[node] = []employment.Assignment{{JobID: "keep", NodeID: node}, {JobID: "canceled", NodeID: node}}
	clock := time.Date(2027, 1, 5, 9, 0, 0, 0, time.UTC)
	asked := map[string]time.Time{}
	var got ObservedReport
	r := &Relay{Upstream: orch, Now: func() time.Time { return clock },
		OnHandOff: func(n identity.NodeID, job string, at time.Time) bool {
			if n != node {
				t.Errorf("asked about node %s", n)
			}
			asked[job] = at
			return job != "canceled"
		},
		OnReport: func(_ context.Context, obs ObservedReport) { got = obs }}
	ctx := context.Background()
	if err := r.Enroll(ctx, node, pub); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		asgs, err := r.PollJobs(ctx, node)
		if err != nil {
			t.Fatal(err)
		}
		if len(asgs) != 1 || asgs[0].JobID != "keep" {
			t.Fatalf("poll %d handed out %+v; want only the allowed job", i, asgs)
		}
		clock = clock.Add(time.Hour) // past the poll cache, so upstream offers both again
	}
	if !asked["canceled"].Equal(clock.Add(-time.Hour)) {
		t.Errorf("refused job last asked at %v; want every poll", asked["canceled"])
	}
	rep := employment.JobReport{JobID: "canceled", NodeID: node, StartedAt: clock, FinishedAt: clock}
	rep.Sign(priv)
	_ = r.ReportJob(ctx, rep)
	if !got.FirstHanded.IsZero() {
		t.Errorf("refused job has a hand-off time %v", got.FirstHanded)
	}
}
