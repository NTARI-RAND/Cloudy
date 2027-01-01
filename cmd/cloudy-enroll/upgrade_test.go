package main

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/NTARI-RAND/Cloudy/internal/opcred"
	"github.com/NTARI-RAND/sohocloud-protocol/operator"
)

func TestUpgradeSignsCoordinatorBoundRequestAndFreshProof(t *testing.T) {
	dir := t.TempDir()
	oldDir, newDir := filepath.Join(dir, "old"), filepath.Join(dir, "new")
	old, err := opcred.GenerateKeyset()
	if err != nil {
		t.Fatal(err)
	}
	if err := old.Save(oldDir); err != nil {
		t.Fatal(err)
	}

	ch := opcred.ChallengeA{ChallengeID: "canonical", OperatorID: "cloudy", Nonce: make([]byte, 16), Seq: 7, Algo: "ml-dsa-65", Idx0: 0, Idx1: 3, TsUnixNano: time.Now().UnixNano()}
	b := opcred.ChallengeB{ChallengeID: "transmit", OperatorID: "cloudy", Nonce: make([]byte, 16), Seq: 8, Algo: "ml-dsa-65", TsUnixNano: ch.TsUnixNano}
	var staged map[int]operator.KeyRecord
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fail := func(message string, err error) {
			t.Errorf("%s: %v", message, err)
			http.Error(w, message, http.StatusBadRequest)
		}
		switch r.URL.Path {
		case "/operators/cloudy/keyset-upgrade":
			var req struct {
				Authorization operator.OperatorTransmission `json:"authorization"`
				PublicKeys    [][]byte                      `json:"public_keys"`
			}
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				fail("decode upgrade", err)
				return
			}
			if err := req.Authorization.VerifyKeysetUpgrade(old.KeyMap(), "soholink", req.PublicKeys); err != nil {
				fail("verify old key authorization", err)
				return
			}
			staged = make(map[int]operator.KeyRecord)
			for i, pub := range req.PublicKeys {
				staged[i] = operator.KeyRecord{Algo: "ml-dsa-65", PublicKey: pub}
			}
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]any{"run_id": "run", "challenges_a": []opcred.ChallengeA{ch}, "challenges_b": []opcred.ChallengeB{b}})
		case "/operators/cloudy/conformance/run/submit":
			var req struct {
				A []opcred.ResponseA `json:"suite_a"`
				B []opcred.ResponseB `json:"suite_b"`
			}
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				fail("decode proof", err)
				return
			}
			if len(req.A) != 1 || len(req.B) != 1 {
				fail("missing suites", nil)
				return
			}
			a, d := req.A[0], req.B[0]
			proof := operator.ConformanceResponse{OperatorID: "cloudy", Challenge: a.CanonicalBytes, Algo: ch.Algo, Idx0: a.Idx0, Idx1: a.Idx1, Sig0: a.Sig0, Sig1: a.Sig1}
			if err := proof.Verify(staged); err != nil {
				fail("verify suite A", err)
				return
			}
			tx := operator.OperatorTransmission{OperatorID: "cloudy", TsUnixNano: b.TsUnixNano, Nonce: b.Nonce, Seq: b.Seq, Algo: b.Algo, Idx0: d.Idx0, Idx1: d.Idx1, Sig0: d.Sig0, Sig1: d.Sig1}
			if err := tx.Verify(staged); err != nil {
				fail("verify suite B", err)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]bool{"passed": true, "activated": true})
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	err = run([]string{"-portal", server.URL, "-slug", "cloudy", "-keys", oldDir, "-key-algorithm", "ml-dsa-65", "-upgrade-from", oldDir, "-coordinator-id", "soholink"}, io.Discard, strings.NewReader(""))
	if err == nil || !strings.Contains(err.Error(), "cannot reuse") {
		t.Fatalf("expected seed reuse rejection, got %v", err)
	}

	err = run([]string{"-portal", server.URL, "-slug", "cloudy", "-keys", newDir, "-gen-keys", "-key-algorithm", "ml-dsa-65", "-upgrade-from", oldDir, "-coordinator-id", "soholink"}, io.Discard, strings.NewReader(""))
	if err != nil {
		t.Fatal(err)
	}
}
