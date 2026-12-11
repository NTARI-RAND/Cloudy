package store

import (
	"context"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"
)

// OperatorJob is a job an operator submits for one of its own nodes
// (migration 031). It carries no participant and no price: the buyer pays the
// producer through the operator's own settlement (Cloudy decisions 0002, 0003).
type OperatorJob struct {
	ID             string
	OperatorID     string
	NodeID         string
	WorkloadType   string // a marketplace workload type, validated by the caller
	ContainerImage string
	CPUCores       int
	RAMMB          int
	StorageGB      int
	GPURequired    bool
}

// CreateOperatorJob writes an operator job as 'scheduled' with its job token,
// in one transaction that first checks, under a row lock, that the node exists
// and belongs to the operator. A node owned by anyone else, or by a
// participant, returns ErrNodeOwnedElsewhere and writes nothing; an unknown
// node returns ErrNodeNotFound.
func CreateOperatorJob(ctx context.Context, db *DB, j OperatorJob, jobToken string) error {
	tx, err := db.Pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("create operator job: begin: %w", err)
	}
	defer tx.Rollback(ctx) //nolint:errcheck // rollback on non-commit paths is intentional

	var owner *string
	err = tx.QueryRow(ctx,
		`SELECT operator_id FROM nodes WHERE id = $1 FOR SHARE`, j.NodeID,
	).Scan(&owner)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrNodeNotFound
	}
	if err != nil {
		return fmt.Errorf("create operator job: read node: %w", err)
	}
	if owner == nil || *owner != j.OperatorID {
		return ErrNodeOwnedElsewhere
	}

	if _, err := tx.Exec(ctx, `
		INSERT INTO jobs (
			id, operator_id, node_id, workload_type, status,
			cpu_cores, ram_mb, storage_gb, gpu_required, container_image, job_token
		) VALUES (
			$1, $2, $3, $4::workload_type, 'scheduled'::job_status,
			$5, $6, $7, $8, $9, $10
		)`,
		j.ID, j.OperatorID, j.NodeID, j.WorkloadType,
		j.CPUCores, j.RAMMB, j.StorageGB, j.GPURequired, j.ContainerImage, jobToken,
	); err != nil {
		return fmt.Errorf("create operator job: insert: %w", err)
	}
	return tx.Commit(ctx)
}
