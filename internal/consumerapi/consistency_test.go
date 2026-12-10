package consumerapi

import (
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"github.com/NTARI-RAND/Cloudy/internal/record"
)

func TestConsistencyRequiresWholeUnsignedDecimalSize(t *testing.T) {
	for _, tc := range []struct {
		name  string
		query string
		want  uint64
		valid bool
	}{
		{name: "omitted defaults to zero", valid: true},
		{name: "empty defaults to zero", query: "from=", valid: true},
		{name: "zero", query: "from=0", valid: true},
		{name: "positive", query: "from=12", want: 12, valid: true},
		{name: "leading zero remains decimal", query: "from=012", want: 12, valid: true},
		{name: "maximum uint64", query: "from=18446744073709551615", want: ^uint64(0), valid: true},
		// Reject ambiguous query decoding before either log generates a proof.
		{name: "malformed escape", query: "from=5%"},
		{name: "unescaped semicolon", query: "from=5;x"},
		{name: "duplicate size", query: "from=1&from=2"},
		{name: "duplicate empty size", query: "from=&from="},
		// Keep the numeric boundary cases beside the query checks.
		{name: "trailing letters", query: "from=0junk"},
		{name: "fraction", query: "from=1.5"},
		{name: "exponent", query: "from=1e2"},
		{name: "hex prefix", query: "from=0x10"},
		{name: "negative", query: "from=-1"},
		{name: "leading plus", query: "from=" + url.QueryEscape("+1")},
		{name: "leading space", query: "from=" + url.QueryEscape(" 1")},
		{name: "trailing space", query: "from=" + url.QueryEscape("1 ")},
		{name: "newline", query: "from=" + url.QueryEscape("1\n")},
		{name: "overflow", query: "from=18446744073709551616"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "/consistency?"+tc.query, nil)
			res := httptest.NewRecorder()
			called := false
			var s Server
			s.serveConsistency(res, req, func(from uint64) ([]record.Hash, uint64, error) {
				called = true
				if from != tc.want {
					t.Errorf("proof requested from %d, want %d", from, tc.want)
				}
				return nil, from, nil
			})
			if !tc.valid {
				if res.Code != http.StatusBadRequest || called {
					t.Fatalf("malformed size: status %d, proof called %t; want 400 before proof generation", res.Code, called)
				}
				if tc.name == "overflow" {
					var body struct{ Error string }
					if err := json.Unmarshal(res.Body.Bytes(), &body); err != nil || body.Error != "from must be an unsigned 64-bit decimal integer" {
						t.Fatalf("overflow diagnostic: %q", res.Body.String())
					}
				}
				return
			}
			if res.Code != http.StatusOK || !called {
				t.Fatalf("valid size: status %d, proof called %t", res.Code, called)
			}
			var body consistencyResponse
			if err := json.Unmarshal(res.Body.Bytes(), &body); err != nil {
				t.Fatal(err)
			}
			if body.From != tc.want || body.Size != tc.want || body.Proof == nil || len(body.Proof) != 0 {
				t.Fatalf("unexpected proof response: %+v", body)
			}
		})
	}
}

func TestConsistencyRoutesRejectMalformedAndOutOfLogSizes(t *testing.T) {
	h := newTestServer(t)
	for _, path := range []string{"/api/v1/drops/checkpoints/consistency", "/api/v1/lifecycle/checkpoints/consistency"} {
		t.Run(path, func(t *testing.T) {
			for _, query := range []string{"", "?from=", "?from=0"} {
				res, body := do(t, h, http.MethodGet, path+query, nil)
				if res.Code != http.StatusOK || body["from"] != float64(0) || body["size"] != float64(0) {
					t.Fatalf("empty log %s: status %d, body %v", query, res.Code, body)
				}
			}
			for _, query := range []string{"?from=0junk", "?from=1", "?from=18446744073709551615", "?from=5%", "?from=5;x", "?from=0&from=0"} {
				res, _ := do(t, h, http.MethodGet, path+query, nil)
				if res.Code != http.StatusBadRequest {
					t.Fatalf("invalid/out-of-log %s: status %d, want 400", query, res.Code)
				}
			}
		})
	}
}

func TestConsistencyRoutesProveTheirOwnPopulatedLogs(t *testing.T) {
	s, err := NewServer(platform)
	if err != nil {
		t.Fatal(err)
	}
	h := s.Handler()
	pubA, privA := key(1)
	pubB, privB := key(2)
	registerMember(t, h, pubA, privA)
	registerMember(t, h, pubB, privB)
	initial := sealExchange(t, h, pubA, privA, pubB, privB)
	openClaim(t, h, pubA, privA, pubB, initial)
	at := time.Now().UTC()
	firstDrop, firstLifecycle := s.opLog.Checkpoint(at), s.lifeLog.Checkpoint(at)
	second := sealExchange(t, h, pubA, privA, pubB, privB)
	openClaim(t, h, pubA, privA, pubB, second)
	sealExchange(t, h, pubA, privA, pubB, privB)

	for _, tc := range []struct {
		route       string
		first, last record.Checkpoint
		wantSize    uint64
	}{
		{"drops", firstDrop, s.opLog.Checkpoint(at), 3},
		{"lifecycle", firstLifecycle, s.lifeLog.Checkpoint(at), 2},
	} {
		t.Run(tc.route, func(t *testing.T) {
			rec, _ := do(t, h, "GET", "/api/v1/"+tc.route+"/checkpoints/consistency?from=1", nil)
			var body consistencyResponse
			if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
				t.Fatal(err)
			}
			if rec.Code != http.StatusOK || body.From != 1 || body.Size != tc.wantSize {
				t.Fatalf("wrong log for route: status %d, body %+v", rec.Code, body)
			}
			proof := make([]record.Hash, len(body.Proof))
			for i, text := range body.Proof {
				hash, err := hex.DecodeString(text)
				if err != nil || len(hash) != len(proof[i]) {
					t.Fatalf("invalid proof hash %q", text)
				}
				copy(proof[i][:], hash)
			}
			tc.first.Sign(s.operatorPriv)
			tc.last.Sign(s.operatorPriv)
			if !record.VerifyConsistencyAs(tc.first, tc.last, proof, s.operatorPub, tc.first.Log) {
				t.Fatal("response does not prove extension of this route's log")
			}
		})
	}
}
