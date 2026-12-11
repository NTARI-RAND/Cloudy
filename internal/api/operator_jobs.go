package api

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"

	"github.com/google/uuid"

	"github.com/NetworkTheoryAppliedResearchInstitute/soholink/internal/orchestrator"
	"github.com/NetworkTheoryAppliedResearchInstitute/soholink/internal/store"
	"github.com/NetworkTheoryAppliedResearchInstitute/soholink/internal/types"
)

// operatorJobSubmitter is the subset of *orchestrator.Orchestrator the
// operator-jobs route needs, so tests can substitute a fake.
type operatorJobSubmitter interface {
	SubmitOperatorJob(ctx context.Context, req orchestrator.OperatorJobRequest) (orchestrator.OperatorJobResponse, error)
}

// operatorJobRequest is the JSON body for POST /operators/jobs. It names the
// node and the work, and nothing else: no buyer, no price. The buyer and the
// price live in the operator's frontend (Cloudy decisions 0002, 0003); an
// unknown field is refused so neither can be attached here.
type operatorJobRequest struct {
	NodeID         string `json:"node_id"`
	WorkloadType   string `json:"workload_type"`
	ContainerImage string `json:"container_image"`
	CPUCores       int    `json:"cpu_cores"`
	RAMMB          int    `json:"ram_mb"`
	StorageGB      int    `json:"storage_gb"`
	GPURequired    bool   `json:"gpu_required"`
}

// handleSubmitOperatorJob lets a verified operator place a job on one of its
// own nodes (slice 2). Mounted behind OperatorAuth only; it also refuses on
// its own without a verified operator, so a mis-wiring fails closed.
//
// 201: job placed, {"job_id","node_id"}. 400: bad request or image not
// allowed. 404: unknown node. 409: the node is not this operator's, or cannot
// take the job now (not listed, offline, too small, opted out).
func handleSubmitOperatorJob(sub operatorJobSubmitter) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		op, ok := OperatorFromContext(r.Context())
		if !ok || op.OperatorID == "" {
			writeError(w, http.StatusUnauthorized, "operator transmission required")
			return
		}
		dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8192))
		dec.DisallowUnknownFields()
		var req operatorJobRequest
		if err := dec.Decode(&req); err != nil {
			writeError(w, http.StatusBadRequest, "invalid JSON body: only node_id, workload_type, container_image, cpu_cores, ram_mb, storage_gb and gpu_required are accepted")
			return
		}
		id, err := uuid.Parse(req.NodeID)
		if err != nil || id.String() != req.NodeID {
			writeError(w, http.StatusBadRequest, "node_id must be a lowercase canonical UUID")
			return
		}

		resp, err := sub.SubmitOperatorJob(r.Context(), orchestrator.OperatorJobRequest{
			OperatorID:     op.OperatorID,
			NodeID:         req.NodeID,
			WorkloadType:   types.MarketplaceWorkloadType(req.WorkloadType),
			ContainerImage: req.ContainerImage,
			CPUCores:       req.CPUCores,
			RAMMB:          req.RAMMB,
			StorageGB:      req.StorageGB,
			GPURequired:    req.GPURequired,
		})
		switch {
		case errors.Is(err, orchestrator.ErrOperatorJobInvalid):
			writeError(w, http.StatusBadRequest, err.Error())
			return
		case errors.Is(err, store.ErrNodeNotFound):
			writeError(w, http.StatusNotFound, "node not found")
			return
		case errors.Is(err, store.ErrNodeOwnedElsewhere):
			writeError(w, http.StatusConflict, "node is not registered by this operator")
			return
		case errors.Is(err, orchestrator.ErrNodeUnavailable):
			writeError(w, http.StatusConflict, err.Error())
			return
		case err != nil:
			writeError(w, http.StatusInternalServerError, "could not place job")
			return
		}
		writeJSON(w, http.StatusCreated, map[string]string{"job_id": resp.JobID, "node_id": resp.NodeID})
	}
}
