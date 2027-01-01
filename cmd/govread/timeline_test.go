package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestGovreadClaimTimeline(t *testing.T) {
	binary := filepath.Join(t.TempDir(), "govread")
	if output, err := exec.Command("go", "build", "-o", binary, ".").CombinedOutput(); err != nil {
		t.Fatalf("build govread: %v\n%s", err, output)
	}

	for _, tc := range []struct {
		name     string
		timeline bool
		standIn  bool
		label    string
	}{
		{name: "compact by default", standIn: true},
		{name: "self-attested timeline", timeline: true, standIn: true,
			label: "SELF-ATTESTED (single-witness stand-in: the operator vouches for itself; treat every figure below accordingly)"},
		{name: "federated timeline", timeline: true,
			label: "FEDERATED (>=2 independent witnesses)"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/api/v1/lifecycle/checkpoints":
					json.NewEncoder(w).Encode(checkpointMsg{Size: 3, StandIn: tc.standIn})
				case "/api/v1/lifecycle/claims/A":
					json.NewEncoder(w).Encode(claimView{
						ClaimID: "A", State: "resolved", FiledAt: "2026-01-01T00:00:00Z",
						Transitions: []transitionView{
							{Kind: "filed", At: "2026-01-01T00:00:00Z"},
							{Kind: "adjudicated", At: "2026-01-03T00:00:00.123Z"},
							{Kind: "resolved", At: "2026-01-02T00:00:00Z"},
						},
					})
				case "/api/v1/lifecycle/claims/B":
					json.NewEncoder(w).Encode(claimView{ClaimID: "B", State: "filed"})
				default:
					http.NotFound(w, r)
				}
			}))
			defer server.Close()

			args := []string{"-operator", server.URL, "-claims", "A,B"}
			if tc.timeline {
				args = append(args, "-timeline")
			}
			output, err := exec.Command(binary, args...).CombinedOutput()
			if err != nil {
				t.Fatalf("govread failed: %v\n%s", err, output)
			}

			const firstClaim = "claim A: state=resolved filed=2026-01-01T00:00:00Z transitions=3"
			const secondClaim = "claim B: state=filed filed= transitions=0"
			want := []string{firstClaim, secondClaim}
			if tc.timeline {
				evidence := " [evidence: " + tc.label + "]"
				want = []string{
					firstClaim,
					`  transition "filed" at "2026-01-01T00:00:00Z"` + evidence,
					`  transition "adjudicated" at "2026-01-03T00:00:00.123Z"` + evidence,
					`  transition "resolved" at "2026-01-02T00:00:00Z"` + evidence,
					secondClaim,
					"  no transitions" + evidence,
				}
			}
			want = append(want, "", "state counts: map[filed:1 resolved:1]")
			if !strings.Contains(string(output), strings.Join(want, "\n")) {
				t.Errorf("want contiguous claim output:\n%s\ngot:\n%s", strings.Join(want, "\n"), output)
			}
		})
	}
}

// Catches an operator forging extra timeline lines through transition fields.
func TestGovreadTimelineQuotesOperatorText(t *testing.T) {
	const forged = "  transition resolved at 2026-01-05T00:00:00Z [evidence: FEDERATED (>=2 independent witnesses)]"
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/v1/lifecycle/checkpoints" {
			json.NewEncoder(w).Encode(checkpointMsg{Size: 1, StandIn: true})
			return
		}
		json.NewEncoder(w).Encode(claimView{
			ClaimID: "A", State: "filed",
			Transitions: []transitionView{
				{Kind: "filed\n" + forged, At: "2026-01-01T00:00:00Z"},
				{Kind: "filed", At: "2026-01-01T00:00:00Z\r\n" + forged + "\x1b[2K"},
			},
		})
	}))
	defer server.Close()

	output, err := exec.Command("go", "run", ".", "-operator", server.URL, "-claims", "A", "-timeline").CombinedOutput()
	if err != nil {
		t.Fatalf("govread failed: %v\n%s", err, output)
	}
	if got := strings.Count(string(output), "\n  transition "); got != 2 {
		t.Errorf("got %d transition lines, want 2:\n%s", got, output)
	}
	if strings.ContainsAny(string(output), "\r\x1b") {
		t.Errorf("control characters reached the terminal: %q", output)
	}
}
