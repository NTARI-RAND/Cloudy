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
// operator credential. The body names the computer and the work only: no
// buyer, no price (decision 0003; SoHoLINK refuses unknown fields).
func PlaceViaOrchestrator(baseURL string, decorate func(*http.Request) error) Placer {
	client := &http.Client{Timeout: 30 * time.Second}
	return func(ctx context.Context, w PlaceRequest) (string, error) {
		body, err := json.Marshal(map[string]any{
			"node_id":         w.NodeID,
			"workload_type":   w.WorkloadType,
			"container_image": w.ContainerImage,
			"cpu_cores":       w.CPUCores,
			"ram_mb":          w.RAMMB,
			"storage_gb":      w.StorageGB,
			"gpu_required":    w.GPURequired,
		})
		if err != nil {
			return "", err
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(baseURL, "/")+"/operators/jobs", bytes.NewReader(body))
		if err != nil {
			return "", err
		}
		req.Header.Set("Content-Type", "application/json")
		if decorate != nil {
			if err := decorate(req); err != nil {
				return "", err
			}
		}
		resp, err := client.Do(req)
		if err != nil {
			return "", err
		}
		defer resp.Body.Close()
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		if resp.StatusCode != http.StatusCreated {
			var e struct {
				Error string `json:"error"`
			}
			msg := strings.TrimSpace(string(raw))
			if json.Unmarshal(raw, &e) == nil && e.Error != "" {
				msg = e.Error
			}
			return "", fmt.Errorf("orchestrator refused the job: status %d: %s", resp.StatusCode, msg)
		}
		var out struct {
			JobID string `json:"job_id"`
		}
		if err := json.Unmarshal(raw, &out); err != nil || out.JobID == "" {
			return "", fmt.Errorf("orchestrator placed the job but sent no job_id: %s", strings.TrimSpace(string(raw)))
		}
		return out.JobID, nil
	}
}
