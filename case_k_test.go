package verdifax

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

// Regression tests for the proven SDK rows of case list group K
// (business-records/case-list/verify-K.md).

// E-rt-04: a GET answered 503 on every try ends with the last answer's
// *APIError, carrying the status, the path and the server's message.
func TestCaseE_Rt04_RetryBudgetReturnsAPIError(t *testing.T) {
	var mu sync.Mutex
	attempts := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		attempts++
		mu.Unlock()
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = io.WriteString(w, `{"error":"down for maintenance"}`)
	}))
	defer srv.Close()
	c, clientErr := NewClient(Config{BaseURL: srv.URL, APIKey: "k", RetryBaseDelay: time.Millisecond})
	if clientErr != nil {
		t.Fatal(clientErr)
	}
	_, healthErr := c.Health(context.Background())
	var api *APIError
	if !errors.As(healthErr, &api) {
		t.Fatalf("E-rt-04: attempts=%d err=%v, want *APIError", attempts, healthErr)
	}
	if api.Status != http.StatusServiceUnavailable || api.Path != "/health" || api.Message != "down for maintenance" {
		t.Fatalf("E-rt-04: got status=%d path=%q message=%q", api.Status, api.Path, api.Message)
	}
	if attempts != DefaultMaxRetries+1 {
		t.Fatalf("E-rt-04: attempts=%d, want %d", attempts, DefaultMaxRetries+1)
	}
	t.Logf("E-rt-04: attempts=%d err=%v", attempts, healthErr)
}

// E-rt-14: a 429 with a short Retry-After waits at least that long before
// the next try.
func TestCaseE_Rt14_RetryAfterHonored(t *testing.T) {
	var mu sync.Mutex
	var times []time.Time
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		times = append(times, time.Now())
		first := len(times) == 1
		mu.Unlock()
		if first {
			w.Header().Set("Retry-After", "1")
			w.WriteHeader(http.StatusTooManyRequests)
			_, _ = io.WriteString(w, `{"error":"rate limit exceeded"}`)
			return
		}
		_, _ = io.WriteString(w, `{"status":"ok"}`)
	}))
	defer srv.Close()
	c, clientErr := NewClient(Config{BaseURL: srv.URL, APIKey: "k", RetryBaseDelay: time.Millisecond})
	if clientErr != nil {
		t.Fatal(clientErr)
	}
	if _, healthErr := c.Health(context.Background()); healthErr != nil {
		t.Fatalf("E-rt-14: %v", healthErr)
	}
	if len(times) != 2 {
		t.Fatalf("E-rt-14: attempts=%d, want 2", len(times))
	}
	if gap := times[1].Sub(times[0]); gap < time.Second {
		t.Fatalf("E-rt-14: retried after %v, before Retry-After: 1", gap)
	}
	t.Logf("E-rt-14: gap=%v", times[1].Sub(times[0]).Round(time.Millisecond))
}

// E-rt-14: a Retry-After longer than 60 seconds is not waited out: the 429
// comes back at once, with no retry spent.
func TestCaseE_Rt14_LongRetryAfterReturnsAtOnce(t *testing.T) {
	var mu sync.Mutex
	attempts := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		attempts++
		mu.Unlock()
		w.Header().Set("Retry-After", "61")
		w.WriteHeader(http.StatusTooManyRequests)
		_, _ = io.WriteString(w, `{"error":"rate limit exceeded"}`)
	}))
	defer srv.Close()
	c, clientErr := NewClient(Config{BaseURL: srv.URL, APIKey: "k", RetryBaseDelay: time.Millisecond})
	if clientErr != nil {
		t.Fatal(clientErr)
	}
	_, healthErr := c.Health(context.Background())
	var api *APIError
	if attempts != 1 || !errors.As(healthErr, &api) || api.Status != http.StatusTooManyRequests {
		t.Fatalf("E-rt-14: attempts=%d err=%v, want 1 attempt and a 429 *APIError", attempts, healthErr)
	}
	t.Logf("E-rt-14: attempts=%d err=%v", attempts, healthErr)
}

// E-rt-14: a Retry-After that would pass the call's deadline returns the
// 429 at once, not a timeout.
func TestCaseE_Rt14_RetryAfterPastDeadlineReturnsAtOnce(t *testing.T) {
	var mu sync.Mutex
	attempts := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		attempts++
		mu.Unlock()
		w.Header().Set("Retry-After", "5")
		w.WriteHeader(http.StatusTooManyRequests)
		_, _ = io.WriteString(w, `{"error":"rate limit exceeded"}`)
	}))
	defer srv.Close()
	c, clientErr := NewClient(Config{BaseURL: srv.URL, APIKey: "k", RetryBaseDelay: time.Millisecond})
	if clientErr != nil {
		t.Fatal(clientErr)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	_, healthErr := c.Health(ctx)
	var api *APIError
	if attempts != 1 || !errors.As(healthErr, &api) || api.Status != http.StatusTooManyRequests {
		t.Fatalf("E-rt-14 deadline: attempts=%d err=%v, want 1 attempt and a 429 *APIError", attempts, healthErr)
	}
}

// E-par-09: a negative RetryBaseDelay is refused when the client is built.
func TestCaseE_Par09_NegativeRetryBaseDelayRefused(t *testing.T) {
	c, clientErr := NewClient(Config{BaseURL: "http://127.0.0.1:1", APIKey: "k", RetryBaseDelay: -time.Second})
	if clientErr == nil {
		t.Fatalf("E-par-09: NewClient accepted RetryBaseDelay=-1s (client %v)", c != nil)
	}
	if _, zeroErr := NewClient(Config{BaseURL: "http://127.0.0.1:1", APIKey: "k"}); zeroErr != nil {
		t.Fatalf("E-par-09: zero RetryBaseDelay refused: %v", zeroErr)
	}
	t.Logf("E-par-09: %v", clientErr)
}

// E-runs-34: a receipt holding integers above 2^53 is kept exactly, and
// every value a float64 holds exactly keeps its float64 type.
func TestCaseE_Runs34_ReceiptIntegersKeptExactly(t *testing.T) {
	const receipt = `{"budget_limit":9007199254740993,"consumed_at_halt":9007199254740995,"envelope_id":"env-1",` +
		`"nested":{"n":[-9007199254740993,1]},"ratio":0.5,"small":42}`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, receipt)
	}))
	defer srv.Close()
	c, clientErr := NewClient(Config{BaseURL: srv.URL, APIKey: "k"})
	if clientErr != nil {
		t.Fatal(clientErr)
	}
	got, getErr := c.GetCCVHaltReceipt(context.Background(), 7)
	if getErr != nil {
		t.Fatal(getErr)
	}
	again, marshalErr := json.Marshal(got)
	if marshalErr != nil {
		t.Fatal(marshalErr)
	}
	if string(again) != receipt {
		t.Fatalf("E-runs-34: saved %s, want %s", again, receipt)
	}
	if _, isFloat := got["small"].(float64); !isFloat {
		t.Fatalf("E-runs-34: small is %T, want float64", got["small"])
	}
	if _, isFloat := got["ratio"].(float64); !isFloat {
		t.Fatalf("E-runs-34: ratio is %T, want float64", got["ratio"])
	}
	t.Logf("E-runs-34: saved %s", again)
}

// C-jobsdk-06: a step whose run failed (a 422 with a failure receipt's
// hash) is not recorded, so the next step follows the step before it.
func TestCaseC_JobSDK06_FailedStepNotRecorded(t *testing.T) {
	var mu sync.Mutex
	var bodies []map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		body := map[string]any{}
		_ = json.Unmarshal(raw, &body)
		mu.Lock()
		bodies = append(bodies, body)
		n := len(bodies)
		mu.Unlock()
		switch n {
		case 2:
			w.WriteHeader(http.StatusUnprocessableEntity)
			_, _ = io.WriteString(w, `{"ok":false,"run_id":9,"error":"complete-record anchor could not be made","error_stage":"BUNDLE_ANCHOR","record_hash":"`+strings.Repeat("f", 64)+`"}`)
		case 4:
			w.WriteHeader(http.StatusUnprocessableEntity)
			_, _ = io.WriteString(w, `{"ok":false,"run_id":11,"error":"policy denied","error_stage":"PEPG","record_hash":"`+strings.Repeat("d", 64)+
				`","deny_receipt":{"envelope_id":"env-1","hash":"`+strings.Repeat("d", 64)+`"}}`)
		default:
			fmt.Fprintf(w, `{"ok":true,"run_id":%d,"record_hash":%q}`, n, strings.Repeat(fmt.Sprint(n), 64))
		}
	}))
	defer srv.Close()
	c, clientErr := NewClient(Config{BaseURL: srv.URL, APIKey: "k"})
	if clientErr != nil {
		t.Fatal(clientErr)
	}
	j, jobErr := c.Job("j")
	if jobErr != nil {
		t.Fatal(jobErr)
	}
	req := func() *AttestRequest {
		return &AttestRequest{PayloadText: "s", ProgramID: strings.Repeat("a", 64), RouteID: "r", RegistryRecordHash: strings.Repeat("b", 64)}
	}
	if _, readErr := j.Step(context.Background(), "read", req()); readErr != nil {
		t.Fatal(readErr)
	}
	if _, scoreErr := j.Step(context.Background(), "score", req()); scoreErr == nil {
		t.Fatal("C-jobsdk-06: the failed step returned no error")
	}
	if _, recorded := j.RecordHashes()["score"]; recorded {
		t.Fatalf("C-jobsdk-06: the failed step is in the map: %v", j.RecordHashes())
	}
	if _, decideErr := j.Step(context.Background(), "decide", req()); decideErr != nil {
		t.Fatal(decideErr)
	}
	previous, _ := bodies[2]["job"].(map[string]any)["previous_record_hashes"].([]any)
	if len(previous) != 1 || previous[0] != strings.Repeat("1", 64) {
		t.Fatalf("C-jobsdk-06: step 3 job block=%v, want previous_record_hashes [step 1]", bodies[2]["job"])
	}
	// A sealed deny is still recorded, so a later step can name it.
	if _, denyErr := j.Step(context.Background(), "deny", req()); denyErr == nil {
		t.Fatal("C-jobsdk-06: the denied step returned no error")
	}
	if got := j.RecordHashes()["deny"]; got != strings.Repeat("d", 64) {
		t.Fatalf("C-jobsdk-06: the denied step is not recorded: %v", j.RecordHashes())
	}
	t.Logf("C-jobsdk-06: step 3 job block=%v", bodies[2]["job"])
}

// E-runs-59 (the Go side): an X-Verdifax-Total that is not decimal digits,
// such as "-5" or "+5", is refused as unreadable, as Python does.
func TestCaseE_Runs59_ExportTotalMustBeDigits(t *testing.T) {
	for _, total := range []string{"-5", "+5", "12abc", "1.5"} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("X-Verdifax-Total", total)
			w.Header().Set("X-Verdifax-Truncated", "false")
			_, _ = io.WriteString(w, "run_id\n1\n")
		}))
		c, clientErr := NewClient(Config{BaseURL: srv.URL, APIKey: "k"})
		if clientErr != nil {
			t.Fatal(clientErr)
		}
		out, exportErr := c.ExportRunsCSV(context.Background(), nil)
		srv.Close()
		if exportErr == nil {
			t.Fatalf("E-runs-59: X-Verdifax-Total=%q accepted, total=%d", total, out.Total)
		}
	}
}
