package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestGovreadExitStatusForClaimReads(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/lifecycle/checkpoints":
			json.NewEncoder(w).Encode(checkpointMsg{Size: 2, StandIn: true})
		case "/api/v1/lifecycle/claims/A", "/api/v1/lifecycle/claims/B":
			json.NewEncoder(w).Encode(claimView{
				ClaimID: strings.TrimPrefix(r.URL.Path, "/api/v1/lifecycle/claims/"),
				State:   "filed",
				FiledAt: "2026-01-01T00:00:00Z",
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	binary := filepath.Join(t.TempDir(), "govread.exe")
	if output, err := exec.Command("go", "build", "-o", binary, ".").CombinedOutput(); err != nil {
		t.Fatalf("build govread: %v\n%s", err, output)
	}

	t.Run("unreadable checkpoint", func(t *testing.T) {
		cmd := exec.Command(binary, "-operator", server.URL+"/missing", "-claims", "A")
		output, err := cmd.CombinedOutput()
		if exit, ok := err.(*exec.ExitError); !ok || exit.ExitCode() != 1 ||
			!strings.Contains(string(output), "reading lifecycle checkpoint") {
			t.Fatalf("expected checkpoint failure with exit status 1: %v, %s", err, output)
		}
	})

	for _, tc := range []struct {
		name       string
		ids        string
		exitCode   int
		wantOutput []string
		wantError  string
	}{
		{
			name: "all readable", ids: "A,B",
			wantOutput: []string{"claim A: state=filed", "claim B: state=filed", "state counts: map[filed:2]"},
		},
		{
			name: "mixed", ids: "missing,A", exitCode: 3,
			wantOutput: []string{"claim missing: unreadable", "claim A: state=filed", "state counts: map[filed:1]", "dwell shape"},
			wantError:  "2 requested, 1 readable, 1 failed",
		},
		{
			name: "all missing", ids: "missing,absent", exitCode: 3,
			wantOutput: []string{"claim missing: unreadable", "claim absent: unreadable", "state counts: map[]"},
			wantError:  "2 requested, 0 readable, 2 failed",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cmd := exec.Command(binary, "-operator", server.URL, "-claims", tc.ids)
			var stderr bytes.Buffer
			cmd.Stderr = &stderr
			stdout, err := cmd.Output()
			if err != nil {
				if _, ok := err.(*exec.ExitError); !ok {
					t.Fatalf("starting govread: %v", err)
				}
			}
			if got := cmd.ProcessState.ExitCode(); got != tc.exitCode {
				t.Errorf("exit code = %d, want %d (stderr: %s)", got, tc.exitCode, &stderr)
			}

			for _, want := range append([]string{"evidence: SELF-ATTESTED"}, tc.wantOutput...) {
				if !strings.Contains(string(stdout), want) {
					t.Errorf("stdout missing %q:\n%s", want, stdout)
				}
			}
			if tc.wantError == "" {
				if stderr.Len() != 0 {
					t.Errorf("unexpected stderr: %s", &stderr)
				}
			} else {
				warning := "govread: incomplete claim read: " + tc.wantError
				if !strings.Contains(stderr.String(), warning) {
					t.Errorf("stderr missing %q:\n%s", warning, &stderr)
				}
				report := string(stdout)
				if pos := strings.Index(report, warning); pos < 0 || pos >= strings.Index(report, "state counts:") {
					t.Errorf("stdout missing warning before state counts:\n%s", report)
				}
			}
		})
	}
}
