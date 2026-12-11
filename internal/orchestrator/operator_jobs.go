package orchestrator

import (
	"context"
	"errors"
	"fmt"

	"github.com/google/uuid"

	"github.com/NetworkTheoryAppliedResearchInstitute/soholink/internal/agent"
	"github.com/NetworkTheoryAppliedResearchInstitute/soholink/internal/store"
	"github.com/NetworkTheoryAppliedResearchInstitute/soholink/internal/types"
)

// Errors from SubmitOperatorJob. The api layer maps them to statuses.
var (
	// ErrOperatorJobInvalid: the request itself is wrong (400).
	ErrOperatorJobInvalid = errors.New("invalid operator job")
	// ErrNodeUnavailable: the named node cannot take this job now — not
	// listed, offline, too small, or opted out of the work (409).
	ErrNodeUnavailable = errors.New("node cannot take this job now")
)

// OperatorJobRequest is a job an operator places on one of its own nodes
// (slice 2). The buyer chose the producer — and so the node — in the
// operator's frontend, where prices live (Cloudy decision 0003); the
// coordinator does no matching and no pricing for it.
type OperatorJobRequest struct {
	OperatorID     string
	NodeID         string
	WorkloadType   types.MarketplaceWorkloadType
	ContainerImage string
	CPUCores       int
	RAMMB          int
	StorageGB      int
	GPURequired    bool
}

// OperatorJobResponse carries the placed job's identity.
type OperatorJobResponse struct {
	JobID  string
	NodeID string
}

// SubmitOperatorJob validates an operator job, checks the image against the
// allowlist (Defense 3) and the node against the live registry with the same
// placement checks the matcher uses, then writes it as 'scheduled' for the
// node to pick up on its next poll. No participant, Stripe lookup or metering
// is involved: the frontend settles the trade (Cloudy decisions 0002, 0003).
//
// Only compute workloads are accepted for now. Print jobs need the
// contributor-confirmation lifecycle, and storage runs on leases rather than
// jobs; both are refused with ErrOperatorJobInvalid until built for operator
// nodes.
func (o *Orchestrator) SubmitOperatorJob(ctx context.Context, req OperatorJobRequest) (OperatorJobResponse, error) {
	if req.OperatorID == "" || req.NodeID == "" {
		return OperatorJobResponse{}, fmt.Errorf("%w: operator and node are required", ErrOperatorJobInvalid)
	}
	if !req.WorkloadType.IsValid() {
		return OperatorJobResponse{}, fmt.Errorf("%w: unknown workload type %q", ErrOperatorJobInvalid, req.WorkloadType)
	}
	if kind, _ := MarketplaceToAgent(req.WorkloadType); kind != agent.WorkloadCompute {
		return OperatorJobResponse{}, fmt.Errorf("%w: workload type %q is not offered for operator nodes yet (compute only)", ErrOperatorJobInvalid, req.WorkloadType)
	}
	if req.CPUCores < 0 || req.RAMMB < 0 || req.StorageGB < 0 {
		return OperatorJobResponse{}, fmt.Errorf("%w: resource sizes must not be negative", ErrOperatorJobInvalid)
	}
	if err := o.checkImage(req.WorkloadType, req.ContainerImage); err != nil {
		return OperatorJobResponse{}, fmt.Errorf("%w: %v", ErrOperatorJobInvalid, err)
	}

	node, ok := o.registry.Get(req.NodeID)
	if !ok {
		return OperatorJobResponse{}, fmt.Errorf("%w: node has not listed itself since the coordinator started", ErrNodeUnavailable)
	}
	if node.OperatorID != req.OperatorID {
		// Same answer as the database check below, so a caller learns nothing
		// about another owner's node.
		return OperatorJobResponse{}, store.ErrNodeOwnedElsewhere
	}
	if code := placementBlocker(node, MatchRequest{
		WorkloadType: req.WorkloadType,
		CPUCores:     req.CPUCores,
		RAMMB:        req.RAMMB,
		StorageGB:    req.StorageGB,
		GPURequired:  req.GPURequired,
	}); code != "" {
		return OperatorJobResponse{}, fmt.Errorf("%w: %s", ErrNodeUnavailable, code)
	}

	jobID := uuid.New().String()
	token, err := GenerateJobToken(jobID, req.NodeID, jobTokenTTL, o.tokenSecret)
	if err != nil {
		return OperatorJobResponse{}, fmt.Errorf("generate job token: %w", err)
	}
	if err := store.CreateOperatorJob(ctx, o.db, store.OperatorJob{
		ID:             jobID,
		OperatorID:     req.OperatorID,
		NodeID:         req.NodeID,
		WorkloadType:   string(req.WorkloadType),
		ContainerImage: req.ContainerImage,
		CPUCores:       req.CPUCores,
		RAMMB:          req.RAMMB,
		StorageGB:      req.StorageGB,
		GPURequired:    req.GPURequired,
	}, token); err != nil {
		return OperatorJobResponse{}, err
	}
	o.registry.AddInFlight(req.NodeID, +1)
	return OperatorJobResponse{JobID: jobID, NodeID: req.NodeID}, nil
}
