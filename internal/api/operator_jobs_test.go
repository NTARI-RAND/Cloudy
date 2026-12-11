package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/NetworkTheoryAppliedResearchInstitute/soholink/internal/orchestrator"
	"github.com/NetworkTheoryAppliedResearchInstitute/soholink/internal/store"
)

// fakeJobs records what reaches the orchestrator and returns a set outcome.
type fakeJobs struct {
	got   []orchestrator.OperatorJobRequest
	resp  orchestrator.OperatorJobResponse
	err   error
	calls int
}

func (f *fakeJobs) SubmitOperatorJob(_ context.Context, req orchestrator.OperatorJobRequest) (orchestrator.OperatorJobResponse, error) {
	f.calls++
	f.got = append(f.got, req)
	return f.resp, f.err
}

func postOperatorJob(t *testing.T, h http.Handler, operatorID string, body map[string]any) *httptest.ResponseRecorder {
	t.Helper()
	b, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, "/operators/jobs", bytes.NewReader(b))
	if operatorID != "" {
		req = asOperator(req, operatorID)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func validJobBody() map[string]any {
	return map[string]any{
		"node_id":         uuid.NewString(),
		"workload_type":   "batch_compute",
		"container_image": "soholink/compute-worker@sha256:0000000000000000000000000000000000000000000000000000000000000000",
		"cpu_cores":       1,
		"ram_mb":          512,
	}
}

func TestSubmitOperatorJob_NoOperator_401(t *testing.T) {
	f := &fakeJobs{}
	rec := postOperatorJob(t, handleSubmitOperatorJob(f), "", validJobBody())
	if rec.Code != http.StatusUnauthorized || f.calls != 0 {
		t.Fatalf("status %d, calls %d; want 401 and no submission", rec.Code, f.calls)
	}
}

// No buyer and no price can be attached on this route: they live in the
// frontend. Unknown fields and malformed node IDs never reach the orchestrator.
func TestSubmitOperatorJob_BadInput_400(t *testing.T) {
	cases := map[string]func(map[string]any){
		"price attached":       func(b map[string]any) { b["price_cents"] = 100 },
		"buyer attached":       func(b map[string]any) { b["participant_id"] = uuid.NewString() },
		"country attached":     func(b map[string]any) { b["country_constraint"] = "US" },
		"node not a uuid":      func(b map[string]any) { b["node_id"] = "node-1" },
		"node uppercase uuid":  func(b map[string]any) { b["node_id"] = strings.ToUpper(uuid.NewString()) },
		"cpu cores not number": func(b map[string]any) { b["cpu_cores"] = "two" },
	}
	for name, mutate := range cases {
		f := &fakeJobs{}
		body := validJobBody()
		mutate(body)
		rec := postOperatorJob(t, handleSubmitOperatorJob(f), "op-a", body)
		if rec.Code != http.StatusBadRequest || f.calls != 0 {
			t.Errorf("%s: status %d, calls %d; want 400 and no submission", name, rec.Code, f.calls)
		}
	}
}

func TestSubmitOperatorJob_PassesOperatorAndMapsOutcomes(t *testing.T) {
	f := &fakeJobs{resp: orchestrator.OperatorJobResponse{JobID: "job-1", NodeID: "n"}}
	body := validJobBody()
	rec := postOperatorJob(t, handleSubmitOperatorJob(f), "op-a", body)
	if rec.Code != http.StatusCreated {
		t.Fatalf("status %d: %s", rec.Code, rec.Body)
	}
	if got := f.got[0]; got.OperatorID != "op-a" || got.NodeID != body["node_id"] || got.CPUCores != 1 || got.RAMMB != 512 {
		t.Errorf("request reaching the orchestrator = %+v", got)
	}
	var resp map[string]string
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil || resp["job_id"] != "job-1" {
		t.Errorf("response = %s (%v)", rec.Body, err)
	}

	for err, want := range map[error]int{
		fmt.Errorf("%w: x", orchestrator.ErrOperatorJobInvalid): http.StatusBadRequest,
		store.ErrNodeNotFound:                                      http.StatusNotFound,
		store.ErrNodeOwnedElsewhere:                                http.StatusConflict,
		fmt.Errorf("%w: offline", orchestrator.ErrNodeUnavailable): http.StatusConflict,
		errors.New("database down"):                                http.StatusInternalServerError,
	} {
		f := &fakeJobs{err: err}
		if rec := postOperatorJob(t, handleSubmitOperatorJob(f), "op-a", validJobBody()); rec.Code != want {
			t.Errorf("%v: status %d, want %d", err, rec.Code, want)
		}
	}
}

// Through api.New: no operator header is a 401; without an orchestrator the
// route is not mounted at all.
func TestSubmitOperatorJob_Wiring(t *testing.T) {
	_, km := testKeyset(t)
	f := &fakeJobs{}
	s := New(nil, orchestrator.NewNodeRegistry(), nil, "", "", "", nil, &fakeVerifier{km: km}, "soholink-test", f)
	b, _ := json.Marshal(validJobBody())
	rec := httptest.NewRecorder()
	s.srv.Handler.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/operators/jobs", bytes.NewReader(b)))
	if rec.Code != http.StatusUnauthorized || f.calls != 0 {
		t.Errorf("no header: status %d, calls %d; want 401, none", rec.Code, f.calls)
	}

	s = New(nil, orchestrator.NewNodeRegistry(), nil, "", "", "", nil, &fakeVerifier{km: km}, "soholink-test", nil)
	rec = httptest.NewRecorder()
	s.srv.Handler.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/operators/jobs", bytes.NewReader(b)))
	if rec.Code == http.StatusCreated {
		t.Error("route served without an orchestrator")
	}
}
