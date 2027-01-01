package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os/exec"
	"reflect"
	"strings"
	"sync"
	"testing"
)

func TestGovreadReadsDistinctClaimsInInputOrder(t *testing.T) {
	const claimsPath = "/api/v1/lifecycle/claims/"
	var mu sync.Mutex
	var reads []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/lifecycle/checkpoints":
			json.NewEncoder(w).Encode(checkpointMsg{Size: 2, StandIn: true})
		case claimsPath + "Z", claimsPath + "A":
			id := strings.TrimPrefix(r.URL.Path, claimsPath)
			mu.Lock()
			reads = append(reads, id)
			mu.Unlock()
			json.NewEncoder(w).Encode(claimView{
				ClaimID: id,
				State:   "filed",
				FiledAt: "2026-01-01T00:00:00Z",
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	cmd := exec.Command("go", "run", ".", "-operator", server.URL, "-claims", "Z,A,Z")
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	output, err := cmd.Output()
	if err != nil {
		t.Fatalf("govread failed: %v\n%s\n%s", err, output, &stderr)
	}

	want := []string{"Z", "A"}
	mu.Lock()
	if !reflect.DeepEqual(reads, want) {
		t.Errorf("claim reads = %v, want %v", reads, want)
	}
	mu.Unlock()

	if got := stderr.String(); got != "govread: skipping duplicate claim ID Z\n" {
		t.Errorf("unexpected duplicate note: %s", got)
	}

	var printed []string
	dwells := 0
	for _, line := range strings.Split(string(output), "\n") {
		if id, ok := strings.CutPrefix(line, "claim "); ok {
			id, _, _ = strings.Cut(id, ":")
			printed = append(printed, id)
		}
		if strings.HasPrefix(line, "  ") {
			dwells++
		}
	}
	if !reflect.DeepEqual(printed, want) {
		t.Errorf("printed claims = %v, want %v", printed, want)
	}
	if !strings.Contains(string(output), "\nstate counts: map[filed:2]\n") || dwells != 2 {
		t.Errorf("want two filed claims and two dwell observations, got:\n%s", output)
	}
}
