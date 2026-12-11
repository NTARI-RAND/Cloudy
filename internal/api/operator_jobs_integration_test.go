//go:build integration

package api

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/NTARI-RAND/sohocloud-protocol/employment"
	"github.com/NTARI-RAND/sohocloud-protocol/fees"
	protoidentity "github.com/NTARI-RAND/sohocloud-protocol/identity"
	"github.com/NTARI-RAND/sohocloud-protocol/listing"
	"github.com/NTARI-RAND/sohocloud-protocol/transport/httpjson"
	"github.com/google/uuid"

	"github.com/NetworkTheoryAppliedResearchInstitute/soholink/internal/agent"
	"github.com/NetworkTheoryAppliedResearchInstitute/soholink/internal/operator"
	"github.com/NetworkTheoryAppliedResearchInstitute/soholink/internal/orchestrator"
	"github.com/NetworkTheoryAppliedResearchInstitute/soholink/internal/protocoladapter"
	"github.com/NetworkTheoryAppliedResearchInstitute/soholink/internal/store"
)

const opJobImage = "soholink/compute-worker@sha256:0000000000000000000000000000000000000000000000000000000000000000"

type opJobFees struct{}

func (opJobFees) CurrentFeeDeclaration(context.Context, string) (fees.FeeDeclaration, error) {
	return fees.FeeDeclaration{CoordinatorID: "soholink", Terms: fees.Terms{ContributorShareBps: 6500, PlatformFeeBps: 3500},
		EffectiveAt: time.Now().UTC(), Seq: 1, Signature: make([]byte, ed25519.SignatureSize)}, nil
}

// signingTransport puts a fresh signed operator transmission on every request.
type signingTransport struct {
	t          *testing.T
	operatorID string
	privs      []ed25519.PrivateKey
	mu         sync.Mutex
	seq        uint64
}

func (s *signingTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	s.mu.Lock()
	s.seq++
	seq := s.seq
	s.mu.Unlock()
	tx := signedTransmission(s.t, s.privs, s.operatorID, seq, 0, 1)
	r = r.Clone(r.Context())
	r.Header.Set(OperatorHeader, EncodeOperatorHeader(tx))
	return http.DefaultTransport.RoundTrip(r)
}

type multiVerifier struct {
	keys map[string]map[int]operator.KeyRecord
}

func (v multiVerifier) GetActiveKeyMap(_ context.Context, id string) (map[int]operator.KeyRecord, error) {
	return v.keys[id], nil
}
func (multiVerifier) CheckAndAdvance(context.Context, string, string, uint64, []byte, string, time.Time) error {
	return nil
}
func (multiVerifier) RecordUsageAndExpire(context.Context, string, int, int) (bool, error) {
	return false, nil
}

func writeOpJobAllowlist(t *testing.T) string {
	t.Helper()
	al := agent.Allowlist{Version: 1, IssuedAt: time.Now(), Entries: []agent.AllowlistEntry{{
		Name: "soholink/compute-worker", Digest: "sha256:0000000000000000000000000000000000000000000000000000000000000000",
		Type: agent.WorkloadCompute, Egress: agent.EgressOutbound,
	}}}
	data, err := json.Marshal(al)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "allowlist.json")
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// The whole slice-2 path on the wire, wired as cmd/orchestrator wires it:
// an operator's node lists itself through the operator; the operator places a
// job on it; the node picks it up on its next poll and reports it; the job
// completes with no participant, no Stripe and no metering row. Another
// operator cannot place work on that node, and the operator cannot place work
// on a participant's node.
func TestOperatorJob_EndToEnd(t *testing.T) {
	db := connectAPITestDB(t)
	ctx := context.Background()
	seedAPIOperator(t, db, "op-jobs")
	seedAPIOperator(t, db, "op-jobs-other")
	t.Cleanup(func() {
		db.Pool.Exec(context.Background(), `DELETE FROM jobs WHERE operator_id IN ('op-jobs','op-jobs-other')`) //nolint:errcheck
	})

	nodePub, nodePriv, _ := ed25519.GenerateKey(rand.Reader)
	nodeID := uuid.NewString()
	if _, err := store.RegisterOperatorNode(ctx, db, "op-jobs", nodeID, nodePub); err != nil {
		t.Fatal(err)
	}

	privs, km := testKeyset(t)
	otherPrivs, otherKM := testKeyset(t)
	v := multiVerifier{keys: map[string]map[int]operator.KeyRecord{"op-jobs": km, "op-jobs-other": otherKM}}

	registry := orchestrator.NewNodeRegistry()
	coordPub, coordPriv, _ := ed25519.GenerateKey(rand.Reader)
	adapter := protocoladapter.New(db, registry, opJobFees{}, "soholink", coordPriv, []byte("op-jobs-secret"))
	gate := func(bare, spiffeGated http.Handler) http.Handler {
		return OperatorOrSPIFFE(v, "soholink", spiffeGated, bare)
	}
	orch := orchestrator.New(db, registry, []byte("op-jobs-secret"), nil, writeOpJobAllowlist(t), false, 0)
	s := New(db, registry, nil, "", "", "", protocoladapter.NewHandler(adapter, nil, false, gate), v, "soholink", orch)
	srv := httptest.NewServer(s.srv.Handler)
	t.Cleanup(srv.Close)

	asOp := func(id string, p []ed25519.PrivateKey) *http.Client {
		return &http.Client{Transport: &signingTransport{t: t, operatorID: id, privs: p}}
	}
	cloudyHTTP, otherHTTP := asOp("op-jobs", privs), asOp("op-jobs-other", otherPrivs)
	cloudy := &httpjson.Client{BaseURL: srv.URL, HTTP: cloudyHTTP}

	submit := func(c *http.Client, body map[string]any) (*http.Response, map[string]string) {
		t.Helper()
		b, _ := json.Marshal(body)
		resp, err := c.Post(srv.URL+"/operators/jobs", "application/json", bytes.NewReader(b))
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var out map[string]string
		_ = json.NewDecoder(resp.Body).Decode(&out)
		return resp, out
	}
	job := map[string]any{"node_id": nodeID, "workload_type": "batch_compute", "container_image": opJobImage, "cpu_cores": 2, "ram_mb": 1024}

	// Before the node has listed itself, it cannot take work.
	if resp, _ := submit(cloudyHTTP, job); resp.StatusCode != http.StatusConflict {
		t.Fatalf("unlisted node: status %d, want 409", resp.StatusCode)
	}

	l := listing.CapabilityListing{NodeID: protoidentity.NodeID(nodeID), Class: listing.ClassStandard,
		Capacity: listing.Capacity{VCPUs: 4, MemMB: 8192, DiskMB: 100 * 1024},
		OptIn:    listing.WorkloadOptIn{Compute: true}, IssuedAt: time.Now().UTC(), Seq: 1}
	l.Sign(nodePriv)
	if err := cloudy.SubmitListing(ctx, l); err != nil {
		t.Fatalf("listing: %v", err)
	}

	if resp, _ := submit(otherHTTP, job); resp.StatusCode != http.StatusConflict {
		t.Errorf("another operator's job on this node: status %d, want 409", resp.StatusCode)
	}
	printJob := map[string]any{"node_id": nodeID, "workload_type": "print_3d", "container_image": opJobImage}
	if resp, _ := submit(cloudyHTTP, printJob); resp.StatusCode != http.StatusBadRequest {
		t.Errorf("print job: status %d, want 400 (compute only for now)", resp.StatusCode)
	}
	tooBig := map[string]any{"node_id": nodeID, "workload_type": "batch_compute", "container_image": opJobImage, "cpu_cores": 64}
	if resp, _ := submit(cloudyHTTP, tooBig); resp.StatusCode != http.StatusConflict {
		t.Errorf("job larger than the node: status %d, want 409", resp.StatusCode)
	}

	resp, out := submit(cloudyHTTP, job)
	if resp.StatusCode != http.StatusCreated || out["job_id"] == "" {
		t.Fatalf("operator job: status %d, %v", resp.StatusCode, out)
	}
	jobID := out["job_id"]

	var operatorID string
	var participant *string
	if err := db.Pool.QueryRow(ctx, `SELECT operator_id, participant_id::text FROM jobs WHERE id = $1`, jobID).Scan(&operatorID, &participant); err != nil {
		t.Fatal(err)
	}
	if operatorID != "op-jobs" || participant != nil {
		t.Errorf("job row: operator %q, participant %v; want op-jobs and none", operatorID, participant)
	}

	asgs, err := cloudy.PollJobs(ctx, protoidentity.NodeID(nodeID))
	if err != nil || len(asgs) != 1 || asgs[0].JobID != jobID || asgs[0].Spec.Image != opJobImage {
		t.Fatalf("poll: %+v, %v; want the placed job", asgs, err)
	}
	if !asgs[0].Verify(coordPub) {
		t.Error("assignment not signed by the coordinator")
	}

	started := time.Now().UTC().Add(-1500 * time.Millisecond)
	rep := employment.JobReport{JobID: jobID, NodeID: protoidentity.NodeID(nodeID), ExitCode: 0,
		StartedAt: started, FinishedAt: started.Add(1200 * time.Millisecond)}
	rep.Sign(nodePriv)
	if err := cloudy.ReportJob(ctx, rep); err != nil {
		t.Fatalf("report: %v", err)
	}
	var status string
	var meterRows int
	if err := db.Pool.QueryRow(ctx, `SELECT status::text, (SELECT count(*) FROM job_metering WHERE job_id = $1) FROM jobs WHERE id = $1`, jobID).Scan(&status, &meterRows); err != nil {
		t.Fatal(err)
	}
	if status != "completed" || meterRows != 0 {
		t.Errorf("after report: status %q, %d metering rows; want completed and none (the frontend prices it)", status, meterRows)
	}

	// The operator cannot place work on a participant's node.
	var pid, pnode string
	if err := db.Pool.QueryRow(ctx, `INSERT INTO participants (email, display_name) VALUES ('opjobs-p@test.com','P') RETURNING id`).Scan(&pid); err != nil {
		t.Fatal(err)
	}
	if err := db.Pool.QueryRow(ctx, `INSERT INTO nodes (participant_id, node_class, hostname, country_code) VALUES ($1,'A','h','US') RETURNING id`, pid).Scan(&pnode); err != nil {
		t.Fatal(err)
	}
	registry.Register(orchestrator.NodeEntry{NodeID: pnode, ParticipantID: pid, NodeClass: "A", Status: "online",
		LastHeartbeat: time.Now(), HardwareProfile: orchestrator.HardwareProfile{CPUCores: 8, RAMMB: 16384, StorageGB: 100}})
	job["node_id"] = pnode
	if resp, _ := submit(cloudyHTTP, job); resp.StatusCode != http.StatusConflict {
		t.Errorf("operator job on a participant's node: status %d, want 409", resp.StatusCode)
	}

	// The database refuses a job with two submitters.
	if _, err := db.Pool.Exec(ctx, `INSERT INTO jobs (participant_id, operator_id, node_id, workload_type) VALUES ($1, 'op-jobs', $2, 'batch_compute')`, pid, nodeID); err == nil {
		t.Error("a job with both a participant and an operator was accepted")
	}
}
