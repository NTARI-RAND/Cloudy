//go:build integration

package store_test

import (
	"context"
	"errors"
	"testing"

	"github.com/google/uuid"

	"github.com/NetworkTheoryAppliedResearchInstitute/soholink/internal/store"
)

func operatorJob(operatorID, nodeID string) store.OperatorJob {
	return store.OperatorJob{
		ID: uuid.NewString(), OperatorID: operatorID, NodeID: nodeID,
		WorkloadType: "batch_compute", ContainerImage: "img@sha256:00", CPUCores: 1, RAMMB: 512,
	}
}

// CreateOperatorJob writes only for the operator's own node, in one
// transaction, and the job carries no participant.
func TestCreateOperatorJob_OwnNodeOnly(t *testing.T) {
	db := connectTestDB(t)
	ctx := context.Background()
	seedOperator(t, db, "op-job-a")
	seedOperator(t, db, "op-job-b")
	t.Cleanup(func() {
		db.Pool.Exec(context.Background(), `DELETE FROM jobs WHERE operator_id IN ('op-job-a','op-job-b')`) //nolint:errcheck
	})
	nodeID := uuid.NewString()
	if _, err := store.RegisterOperatorNode(ctx, db, "op-job-a", nodeID, newKey(t)); err != nil {
		t.Fatal(err)
	}

	j := operatorJob("op-job-a", nodeID)
	if err := store.CreateOperatorJob(ctx, db, j, "tok-"+j.ID); err != nil {
		t.Fatalf("own node: %v", err)
	}
	var status, operatorID string
	var participant *string
	if err := db.Pool.QueryRow(ctx, `SELECT status::text, operator_id, participant_id::text FROM jobs WHERE id = $1`, j.ID).Scan(&status, &operatorID, &participant); err != nil {
		t.Fatal(err)
	}
	if status != "scheduled" || operatorID != "op-job-a" || participant != nil {
		t.Errorf("job = %s/%s/%v; want scheduled, op-job-a, no participant", status, operatorID, participant)
	}

	other := operatorJob("op-job-b", nodeID)
	if err := store.CreateOperatorJob(ctx, db, other, "tok-"+other.ID); !errors.Is(err, store.ErrNodeOwnedElsewhere) {
		t.Errorf("another operator's node = %v; want ErrNodeOwnedElsewhere", err)
	}
	personNode := seedParticipantNode(t, db)
	onPerson := operatorJob("op-job-a", personNode)
	if err := store.CreateOperatorJob(ctx, db, onPerson, "tok-"+onPerson.ID); !errors.Is(err, store.ErrNodeOwnedElsewhere) {
		t.Errorf("a participant's node = %v; want ErrNodeOwnedElsewhere", err)
	}
	missing := operatorJob("op-job-a", uuid.NewString())
	if err := store.CreateOperatorJob(ctx, db, missing, "tok-"+missing.ID); !errors.Is(err, store.ErrNodeNotFound) {
		t.Errorf("unknown node = %v; want ErrNodeNotFound", err)
	}
	var n int
	if err := db.Pool.QueryRow(ctx, `SELECT count(*) FROM jobs WHERE id = ANY($1)`, []string{other.ID, onPerson.ID, missing.ID}).Scan(&n); err != nil || n != 0 {
		t.Errorf("refused jobs written: %d (%v)", n, err)
	}
}

// A completed operator job is priced and paid by its frontend: the
// coordinator writes no metering row for it, even when the node's hardware
// profile would let it compute one.
func TestCompleteJob_OperatorJobIsNotMetered(t *testing.T) {
	db := connectTestDB(t)
	ctx := context.Background()
	seedOperator(t, db, "op-job-meter")
	t.Cleanup(func() {
		db.Pool.Exec(context.Background(), `DELETE FROM jobs WHERE operator_id = 'op-job-meter'`) //nolint:errcheck
	})
	nodeID := uuid.NewString()
	if _, err := store.RegisterOperatorNode(ctx, db, "op-job-meter", nodeID, newKey(t)); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Pool.Exec(ctx, `UPDATE nodes SET hardware_profile = '{"CPUCores":4,"RAMMB":8192}' WHERE id = $1`, nodeID); err != nil {
		t.Fatal(err)
	}
	j := operatorJob("op-job-meter", nodeID)
	if err := store.CreateOperatorJob(ctx, db, j, "tok-"+j.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Pool.Exec(ctx, `UPDATE jobs SET status = 'running', started_at = NOW() - INTERVAL '1 hour' WHERE id = $1`, j.ID); err != nil {
		t.Fatal(err)
	}
	zero := 0
	status, err := store.CompleteJob(ctx, db, j.ID, &zero, "", false)
	if err != nil || status != "completed" {
		t.Fatalf("CompleteJob = %q, %v", status, err)
	}
	var rows int
	if err := db.Pool.QueryRow(ctx, `SELECT count(*) FROM job_metering WHERE job_id = $1`, j.ID).Scan(&rows); err != nil || rows != 0 {
		t.Errorf("metering rows = %d (%v); want 0", rows, err)
	}
}
