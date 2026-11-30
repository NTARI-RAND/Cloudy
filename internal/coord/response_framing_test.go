package coord

import (
	"context"
	"net/http"
	"net/http/httptest"
	"reflect"
	"testing"

	"github.com/NTARI-RAND/sohocloud-protocol/fees"
)

// Reverting the protocol pin would silently accept an extra response value.
func TestCoordinatorResponseFraming(t *testing.T) {
	for _, operator := range []bool{false, true} {
		for _, suffix := range []string{" \t\r\n", " {}"} {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				body := `[{"JobID":"job-1"}]`
				if r.URL.Path == "/v0/fees" {
					body = `{"CoordinatorID":"coordinator-1"}`
				}
				_, _ = w.Write([]byte(body + suffix))
			}))
			client := Dial(server.URL)
			if operator {
				client = DialAsOperator(server.URL, func(*http.Request) error { return nil })
			}
			jobs, jobsError := client.PollJobs(context.Background(), "node")
			fee, feesError := client.Fees(context.Background())
			server.Close()
			if suffix == " {}" {
				if jobsError == nil || jobs != nil || feesError == nil || !reflect.DeepEqual(fee, fees.FeeDeclaration{}) {
					t.Fatalf("operator=%v: malformed responses returned jobs=%+v (%v), fees=%+v (%v)", operator, jobs, jobsError, fee, feesError)
				}
				continue
			}
			if jobsError != nil || feesError != nil {
				t.Fatalf("operator=%v suffix=%q jobs=%v fees=%v", operator, suffix, jobsError, feesError)
			}
			if len(jobs) != 1 || jobs[0].JobID != "job-1" || fee.CoordinatorID != "coordinator-1" {
				t.Fatalf("operator=%v: decoded jobs=%+v, fees=%+v", operator, jobs, fee)
			}
		}
	}
}
