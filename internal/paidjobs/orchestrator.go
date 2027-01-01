package paidjobs

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

// PlaceViaOrchestrator returns a Placer that places jobs with a SoHoLINK-style
// orchestrator (POST /operators/jobs), authenticated by decorate, the
// operator credential. The body names the job ID Cloudy chose, the computer
// and the work only: no buyer, no price (decision 0003; SoHoLINK refuses
// unknown fields). Sending the same job ID again finds the same job, so a
// retry after an unclear answer never places it twice.
//
// A 201 (placed) or 200 (already placed under this ID) that echoes the job ID
// is success. Any 4xx is a clear refusal (*RefusedError). Everything else (a
// 5xx, a timeout, a lost connection, a reply without the job ID) means the
// result is unknown.
func PlaceViaOrchestrator(baseURL string, decorate func(*http.Request) error) Placer {
	client := &http.Client{Timeout: 30 * time.Second}
	return func(ctx context.Context, jobID string, w PlaceRequest) error {
		body, err := json.Marshal(map[string]any{
			"job_id":          jobID,
			"node_id":         w.NodeID,
			"workload_type":   w.WorkloadType,
			"container_image": w.ContainerImage,
			"cpu_cores":       w.CPUCores,
			"ram_mb":          w.RAMMB,
			"storage_gb":      w.StorageGB,
			"gpu_required":    w.GPURequired,
		})
		if err != nil {
			return err
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(baseURL, "/")+"/operators/jobs", bytes.NewReader(body))
		if err != nil {
			return err
		}
		req.Header.Set("Content-Type", "application/json")
		if decorate != nil {
			if err := decorate(req); err != nil {
				return err
			}
		}
		resp, err := client.Do(req)
		if err != nil {
			return err // unknown: the request may have reached the orchestrator
		}
		defer resp.Body.Close()
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		switch {
		case resp.StatusCode == http.StatusCreated || resp.StatusCode == http.StatusOK:
			var out struct {
				JobID string `json:"job_id"`
			}
			if err := json.Unmarshal(raw, &out); err != nil || out.JobID != jobID {
				return fmt.Errorf("orchestrator answered %d without job_id %s: %s", resp.StatusCode, jobID, strings.TrimSpace(string(raw)))
			}
			return nil
		case resp.StatusCode >= 400 && resp.StatusCode < 500:
			return &RefusedError{Status: resp.StatusCode, Reason: reason(raw)}
		default:
			return fmt.Errorf("orchestrator answered %d: %s", resp.StatusCode, reason(raw))
		}
	}
}

// reason reads the "error" field of a JSON body, or the trimmed body.
func reason(raw []byte) string {
	var e struct {
		Error string `json:"error"`
	}
	if json.Unmarshal(raw, &e) == nil && e.Error != "" {
		return e.Error
	}
	return strings.TrimSpace(string(raw))
}
