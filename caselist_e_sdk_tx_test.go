package verdifax

// Case list group e_sdk, SDK transport rows (December 8, 2026). Each test is
// named after its case ID and checks the "Right answer" column of
// business-records/case-list/E-sdks-connector-cli.md against the working
// tree. Servers listen on 127.0.0.1 only. Rows fixed since are in
// caselist_e_sdk_fixed_test.go.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

const (
	esdkTxHash  = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	esdkTxHash2 = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
)

// esdkTxSeen is one request a test server received.
type esdkTxSeen struct {
	At     time.Time
	Method string
	URI    string
	Header http.Header
	Body   []byte
}

// esdkTxRecorder records every request a test server receives.
type esdkTxRecorder struct {
	mu   sync.Mutex
	reqs []esdkTxSeen
}

func (r *esdkTxRecorder) add(req *http.Request) int {
	body, _ := io.ReadAll(req.Body)
	r.mu.Lock()
	defer r.mu.Unlock()
	r.reqs = append(r.reqs, esdkTxSeen{At: time.Now(), Method: req.Method, URI: req.RequestURI, Header: req.Header.Clone(), Body: body})
	return len(r.reqs)
}

func (r *esdkTxRecorder) all() []esdkTxSeen {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]esdkTxSeen(nil), r.reqs...)
}

// esdkTxServe starts a server that calls handle with each request's
// 1-based number.
func esdkTxServe(t *testing.T, handle func(w http.ResponseWriter, r *http.Request, n int)) (string, *esdkTxRecorder) {
	t.Helper()
	rec := &esdkTxRecorder{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		handle(w, r, rec.add(r))
	}))
	t.Cleanup(srv.Close)
	return srv.URL, rec
}

func esdkTxJSON(w http.ResponseWriter, status int, body string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = io.WriteString(w, body)
}

// esdkTxDrop closes the connection without an answer: a network failure.
func esdkTxDrop(w http.ResponseWriter) {
	conn, _, err := w.(http.Hijacker).Hijack()
	if err == nil {
		_ = conn.Close()
	}
}

func esdkTxClient(t *testing.T, cfg Config) *Client {
	t.Helper()
	if cfg.APIKey == "" {
		cfg.APIKey = "k"
	}
	if cfg.RetryBaseDelay == 0 {
		cfg.RetryBaseDelay = time.Millisecond
	}
	c, err := NewClient(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func esdkTxClearEnv(t *testing.T) {
	t.Helper()
	for _, name := range []string{"VERDIFAX_BASE_URL", "VERDIFAX_API_URL", "VERDIFAX_API_KEY", "VERDIFAX_TIMEOUT_MS",
		"VERDIFAX_USER_AGENT", "VERDIFAX_MAX_RETRIES", "VERDIFAX_SIGNING_KEY"} {
		t.Setenv(name, "")
	}
}

func esdkTxRequest() *ExecuteRequest {
	return &ExecuteRequest{PayloadText: "p", ProgramID: esdkTxHash, RouteID: "r", RegistryRecordHash: esdkTxHash2}
}

// ── Client construction and settings ────────────────────────────────────────

// E-tx-04
func TestCaseE_Tx04_TxNoSchemeIsATransportError(t *testing.T) {
	t.Run("E-tx-04", func(t *testing.T) {
		c := esdkTxClient(t, Config{BaseURL: "api.verdifax.com"})
		_, err := c.Health(context.Background())
		var apiErr *APIError
		if err == nil || errors.As(err, &apiErr) || !strings.Contains(err.Error(), "HTTP transport") ||
			!strings.Contains(err.Error(), "unsupported protocol scheme") {
			t.Fatalf("E-tx-04: err=%v, want the SDK's transport error", err)
		}
	})
}

// E-tx-12
func TestCaseE_Tx12_TxEmptyAPIKeyEnvSendsNoKey(t *testing.T) {
	t.Run("E-tx-12", func(t *testing.T) {
		base, rec := esdkTxServe(t, func(w http.ResponseWriter, r *http.Request, n int) { esdkTxJSON(w, 200, `{"ok":true}`) })
		esdkTxClearEnv(t)
		t.Setenv("VERDIFAX_BASE_URL", base)
		c, err := FromEnv()
		if err != nil {
			t.Fatal(err)
		}
		if _, err := c.Health(context.Background()); err != nil {
			t.Fatal(err)
		}
		if got, has := rec.all()[0].Header[HeaderAPIKey]; has {
			t.Fatalf("E-tx-12: key header sent: %q", got)
		}
	})
}

// E-tx-15
func TestCaseE_Tx15_TxCallersHTTPClientUsedAsIs(t *testing.T) {
	t.Run("E-tx-15", func(t *testing.T) {
		base, rec := esdkTxServe(t, func(w http.ResponseWriter, r *http.Request, n int) {
			if r.URL.Path == "/slow" {
				time.Sleep(60 * time.Millisecond)
				esdkTxJSON(w, 200, `{"ok":true}`)
				return
			}
			esdkTxJSON(w, 503, `{"error":"down"}`)
		})
		own := &http.Client{}
		c := esdkTxClient(t, Config{BaseURL: base, HTTPClient: own, Timeout: time.Millisecond, MaxRetries: 5})
		if c.httpClient != own {
			t.Fatal("E-tx-15: the caller's http.Client was replaced")
		}
		if _, err := c.Health(context.Background()); err == nil {
			t.Fatal("E-tx-15: want the 503 error")
		}
		if got := len(rec.all()); got != 1 {
			t.Fatalf("E-tx-15: %d requests, want 1 (no retry wrapper)", got)
		}
		// Config.Timeout (1 ms) is ignored: a 60 ms answer still arrives.
		if err := c.doRequest(context.Background(), "GET", "/slow", nil, nil); err != nil {
			t.Fatalf("E-tx-15: Config.Timeout applied to the caller's client: %v", err)
		}
	})
}

// ── Environment builders ────────────────────────────────────────────────────

// E-tenv-03
func TestCaseE_Tenv03_TxMaxRetriesWordRefused(t *testing.T) {
	t.Run("E-tenv-03", func(t *testing.T) {
		esdkTxClearEnv(t)
		t.Setenv("VERDIFAX_MAX_RETRIES", "three")
		if _, err := FromEnv(); err == nil || !strings.Contains(err.Error(), "VERDIFAX_MAX_RETRIES") {
			t.Fatalf("E-tenv-03: err=%v", err)
		}
	})
}

// E-tenv-05
func TestCaseE_Tenv05_TxNegativeMaxRetriesTurnsRetriesOff(t *testing.T) {
	t.Run("E-tenv-05", func(t *testing.T) {
		base, rec := esdkTxServe(t, func(w http.ResponseWriter, r *http.Request, n int) { esdkTxJSON(w, 503, `{"error":"down"}`) })
		esdkTxClearEnv(t)
		t.Setenv("VERDIFAX_BASE_URL", base)
		t.Setenv("VERDIFAX_MAX_RETRIES", "-1")
		c, err := FromEnv()
		if err != nil {
			t.Fatal(err)
		}
		var apiErr *APIError
		if _, err := c.Health(context.Background()); !errors.As(err, &apiErr) || apiErr.Status != 503 {
			t.Fatalf("E-tenv-05: err=%v", err)
		}
		if got := len(rec.all()); got != 1 {
			t.Fatalf("E-tenv-05: %d requests, want 1", got)
		}
	})
}

// E-tenv-06
func TestCaseE_Tenv06_TxTimeoutEnvUnsetOrEmptyIs90s(t *testing.T) {
	t.Run("E-tenv-06", func(t *testing.T) {
		esdkTxClearEnv(t)
		c, err := FromEnv()
		if err != nil {
			t.Fatal(err)
		}
		if c.httpClient.Timeout != 90*time.Second {
			t.Fatalf("E-tenv-06: timeout %v", c.httpClient.Timeout)
		}
	})
}

// E-tenv-07
func TestCaseE_Tenv07_TxSigningKeyNeverReadFromEnv(t *testing.T) {
	t.Run("E-tenv-07", func(t *testing.T) {
		esdkTxClearEnv(t)
		t.Setenv("VERDIFAX_SIGNING_KEY", strings.Repeat("00", 32))
		c, err := FromEnv()
		if err != nil {
			t.Fatal(err)
		}
		if c.signer.Load() != nil {
			t.Fatal("E-tenv-07: a signing key was read from the environment")
		}
	})
}

// ── Retries and backoff ─────────────────────────────────────────────────────

// E-rt-02
func TestCaseE_Rt02_429_502_Tx504AreRetriedLike503(t *testing.T) {
	for _, status := range []int{429, 502, 504} {
		t.Run("E-rt-02", func(t *testing.T) {
			base, rec := esdkTxServe(t, func(w http.ResponseWriter, r *http.Request, n int) {
				if n == 1 {
					esdkTxJSON(w, status, `{"error":"x"}`)
					return
				}
				esdkTxJSON(w, 200, `{"ok":true}`)
			})
			out, err := esdkTxClient(t, Config{BaseURL: base}).Health(context.Background())
			if err != nil || !out.OK || len(rec.all()) != 2 {
				t.Fatalf("E-rt-02: status %d: out=%v err=%v requests=%d", status, out, err, len(rec.all()))
			}
		})
	}
}

// E-rt-03
func TestCaseE_Rt03_TxNetworkFailureThenSuccess(t *testing.T) {
	t.Run("E-rt-03", func(t *testing.T) {
		base, rec := esdkTxServe(t, func(w http.ResponseWriter, r *http.Request, n int) {
			if n == 1 {
				esdkTxDrop(w)
				return
			}
			esdkTxJSON(w, 200, `{"ok":true}`)
		})
		out, err := esdkTxClient(t, Config{BaseURL: base}).Health(context.Background())
		if err != nil || !out.OK || len(rec.all()) != 2 {
			t.Fatalf("E-rt-03: out=%v err=%v requests=%d", out, err, len(rec.all()))
		}
	})
}

// E-rt-04
func TestCaseE_Rt04_TxBudgetSpentGivesAPIError(t *testing.T) {
	// Regression test: case_k_test.go TestCaseE_Rt04_RetryBudgetReturnsAPIError.
	t.Run("E-rt-04", func(t *testing.T) {
		base, rec := esdkTxServe(t, func(w http.ResponseWriter, r *http.Request, n int) {
			esdkTxJSON(w, 503, `{"error":"down for maintenance"}`)
		})
		_, err := esdkTxClient(t, Config{BaseURL: base}).Health(context.Background())
		var apiErr *APIError
		if !errors.As(err, &apiErr) || apiErr.Status != 503 || apiErr.Message != "down for maintenance" {
			t.Fatalf("E-rt-04: err=%v", err)
		}
		if got := len(rec.all()); got != DefaultMaxRetries+1 {
			t.Fatalf("E-rt-04: %d requests", got)
		}
	})
}

// E-rt-05
func TestCaseE_Rt05_TxNetworkFailureEveryTry(t *testing.T) {
	t.Run("E-rt-05", func(t *testing.T) {
		base, rec := esdkTxServe(t, func(w http.ResponseWriter, r *http.Request, n int) { esdkTxDrop(w) })
		_, err := esdkTxClient(t, Config{BaseURL: base, MaxRetries: 2}).Health(context.Background())
		var apiErr *APIError
		if err == nil || errors.As(err, &apiErr) || !strings.Contains(err.Error(), "HTTP transport") {
			t.Fatalf("E-rt-05: err=%v", err)
		}
		if got := len(rec.all()); got != 3 {
			t.Fatalf("E-rt-05: %d requests, want budget + 1 = 3", got)
		}
	})
}

// E-rt-07
func TestCaseE_Rt07_Tx500IsNotRetried(t *testing.T) {
	t.Run("E-rt-07", func(t *testing.T) {
		base, rec := esdkTxServe(t, func(w http.ResponseWriter, r *http.Request, n int) { esdkTxJSON(w, 500, `{"error":"boom"}`) })
		_, err := esdkTxClient(t, Config{BaseURL: base}).Health(context.Background())
		var apiErr *APIError
		if !errors.As(err, &apiErr) || apiErr.Status != 500 || len(rec.all()) != 1 {
			t.Fatalf("E-rt-07: err=%v requests=%d", err, len(rec.all()))
		}
	})
}

// E-rt-10
func TestCaseE_Rt10_TxHeadAndOptionsRetriedLikeGet(t *testing.T) {
	for _, method := range []string{http.MethodHead, http.MethodOptions} {
		t.Run("E-rt-10", func(t *testing.T) {
			base, rec := esdkTxServe(t, func(w http.ResponseWriter, r *http.Request, n int) {
				if n == 1 {
					w.WriteHeader(503)
					return
				}
				w.WriteHeader(200)
			})
			c := esdkTxClient(t, Config{BaseURL: base})
			if err := c.doRequest(context.Background(), method, "/health", nil, nil); err != nil {
				t.Fatal(err)
			}
			seen := rec.all()
			if len(seen) != 2 || seen[0].Method != method || seen[1].Method != method {
				t.Fatalf("E-rt-10: %s: %d requests", method, len(seen))
			}
		})
	}
}

// E-rt-13
func TestCaseE_Rt13_TxBackoffIsFullJitter(t *testing.T) {
	t.Run("E-rt-13", func(t *testing.T) {
		const base = 40 * time.Millisecond
		nearTop := 0
		total := 0
		for run := 0; run < 3; run++ {
			url, rec := esdkTxServe(t, func(w http.ResponseWriter, r *http.Request, n int) { esdkTxJSON(w, 503, `{"error":"down"}`) })
			c := esdkTxClient(t, Config{BaseURL: url, MaxRetries: 3, RetryBaseDelay: base})
			_, _ = c.Health(context.Background())
			seen := rec.all()
			if len(seen) != 4 {
				t.Fatalf("E-rt-13: %d requests", len(seen))
			}
			for i := 1; i < len(seen); i++ {
				gap := seen[i].At.Sub(seen[i-1].At)
				window := base * time.Duration(1<<uint(i-1))
				if gap > window+250*time.Millisecond {
					t.Fatalf("E-rt-13: retry %d waited %v, window 0..%v", i, gap, window)
				}
				if gap >= window*9/10 {
					nearTop++
				}
				total++
			}
		}
		// With full jitter, every wait landing in the top tenth of its window
		// has a chance of 1 in 10^9.
		if nearTop == total {
			t.Fatalf("E-rt-13: all %d waits were at the top of their window: no jitter", total)
		}
	})
}

// E-rt-14
func TestCaseE_Rt14_TxLongRetryAfterReturnsAtOnce(t *testing.T) {
	// Regression test: case_k_test.go TestCaseE_Rt14_RetryAfterHonored and its peers.
	t.Run("E-rt-14", func(t *testing.T) {
		base, rec := esdkTxServe(t, func(w http.ResponseWriter, r *http.Request, n int) {
			w.Header().Set("Retry-After", "86400")
			esdkTxJSON(w, 429, `{"error":"rate limit exceeded"}`)
		})
		_, err := esdkTxClient(t, Config{BaseURL: base}).Health(context.Background())
		var apiErr *APIError
		if !errors.As(err, &apiErr) || apiErr.Status != 429 || len(rec.all()) != 1 {
			t.Fatalf("E-rt-14: err=%v requests=%d", err, len(rec.all()))
		}
	})
}

// E-rt-15
func TestCaseE_Rt15_TxCancelDuringBackoffStopsAtOnce(t *testing.T) {
	t.Run("E-rt-15", func(t *testing.T) {
		base, rec := esdkTxServe(t, func(w http.ResponseWriter, r *http.Request, n int) {
			w.Header().Set("Retry-After", "30")
			esdkTxJSON(w, 503, `{"error":"down"}`)
		})
		c := esdkTxClient(t, Config{BaseURL: base})
		ctx, cancel := context.WithCancel(context.Background())
		time.AfterFunc(100*time.Millisecond, cancel)
		started := time.Now()
		_, err := c.Health(ctx)
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("E-rt-15: err=%v, want the context error", err)
		}
		if took := time.Since(started); took > 3*time.Second {
			t.Fatalf("E-rt-15: returned after %v", took)
		}
		if got := len(rec.all()); got != 1 {
			t.Fatalf("E-rt-15: %d requests", got)
		}
	})
}

// ── Timeouts ────────────────────────────────────────────────────────────────

// E-to-03
func TestCaseE_To03_TxPostTimeoutIsNotRetried(t *testing.T) {
	t.Run("E-to-03", func(t *testing.T) {
		release := make(chan struct{})
		base, rec := esdkTxServe(t, func(w http.ResponseWriter, r *http.Request, n int) {
			select {
			case <-release:
			case <-time.After(2 * time.Second):
			}
			esdkTxJSON(w, 200, `{"ok":true}`)
		})
		defer close(release)
		c := esdkTxClient(t, Config{BaseURL: base, Timeout: 100 * time.Millisecond})
		_, err := c.Execute(context.Background(), esdkTxRequest())
		var apiErr *APIError
		if err == nil || errors.As(err, &apiErr) || !strings.Contains(err.Error(), "HTTP transport") {
			t.Fatalf("E-to-03: err=%v, want a transport error", err)
		}
		time.Sleep(150 * time.Millisecond)
		if got := len(rec.all()); got != 1 {
			t.Fatalf("E-to-03: %d requests, want 1", got)
		}
	})
}

// ── HTTP status to error mapping ────────────────────────────────────────────

// E-err-09
func TestCaseE_Err09_Tx413IsAnAPIError(t *testing.T) {
	t.Run("E-err-09", func(t *testing.T) {
		base, _ := esdkTxServe(t, func(w http.ResponseWriter, r *http.Request, n int) {
			esdkTxJSON(w, 413, `{"error":"request body too large"}`)
		})
		err := esdkTxClient(t, Config{BaseURL: base}).DownloadAuditPDFWithAnswer(context.Background(), 7, FormatBrief, "answer", io.Discard)
		var apiErr *APIError
		if !errors.As(err, &apiErr) || apiErr.Status != 413 || !strings.Contains(apiErr.Message, "request body too large") {
			t.Fatalf("E-err-09: err=%v", err)
		}
	})
}

// E-err-10
func TestCaseE_Err10_TxTrialQuotaOnExecuteNotRetried(t *testing.T) {
	t.Run("E-err-10", func(t *testing.T) {
		base, rec := esdkTxServe(t, func(w http.ResponseWriter, r *http.Request, n int) {
			w.Header().Set("Retry-After", "86400")
			esdkTxJSON(w, 429, `{"error":"trial_quota_exceeded","message":"This trial key has used its runs.","limit":100,"used":100,"window_days":30}`)
		})
		_, err := esdkTxClient(t, Config{BaseURL: base}).Execute(context.Background(), esdkTxRequest())
		var apiErr *APIError
		if !errors.As(err, &apiErr) || apiErr.Status != 429 || apiErr.Message != "trial_quota_exceeded" {
			t.Fatalf("E-err-10: err=%v", err)
		}
		if got := len(rec.all()); got != 1 {
			t.Fatalf("E-err-10: %d requests", got)
		}
	})
}

// E-err-12
func TestCaseE_Err12_TxHTMLErrorBodyIsTheMessage(t *testing.T) {
	t.Run("E-err-12", func(t *testing.T) {
		const html = "<html><body>Bad gateway from the proxy</body></html>"
		base, _ := esdkTxServe(t, func(w http.ResponseWriter, r *http.Request, n int) {
			w.Header().Set("Content-Type", "text/html")
			w.WriteHeader(500)
			_, _ = io.WriteString(w, html+"\n")
		})
		_, err := esdkTxClient(t, Config{BaseURL: base}).Health(context.Background())
		var apiErr *APIError
		if !errors.As(err, &apiErr) || apiErr.Status != 500 || apiErr.Message != html {
			t.Fatalf("E-err-12: err=%v", err)
		}
	})
}

// E-err-13
func TestCaseE_Err13_TxEmptyErrorBodyEmptyMessage(t *testing.T) {
	t.Run("E-err-13", func(t *testing.T) {
		base, _ := esdkTxServe(t, func(w http.ResponseWriter, r *http.Request, n int) { w.WriteHeader(500) })
		_, err := esdkTxClient(t, Config{BaseURL: base}).Health(context.Background())
		var apiErr *APIError
		if !errors.As(err, &apiErr) || apiErr.Status != 500 || apiErr.Message != "" {
			t.Fatalf("E-err-13: err=%v", err)
		}
	})
}

// ── Response parsing ────────────────────────────────────────────────────────

// E-rsp-02
func TestCaseE_Rsp02_Tx2xxNotJSONIsAnSDKError(t *testing.T) {
	t.Run("E-rsp-02", func(t *testing.T) {
		base, _ := esdkTxServe(t, func(w http.ResponseWriter, r *http.Request, n int) {
			w.Header().Set("Content-Type", "text/html")
			_, _ = io.WriteString(w, "<html>sign in</html>")
		})
		out, err := esdkTxClient(t, Config{BaseURL: base}).Health(context.Background())
		var apiErr *APIError
		if out != nil || err == nil || errors.As(err, &apiErr) || !strings.Contains(err.Error(), "decode response body") {
			t.Fatalf("E-rsp-02: out=%v err=%v", out, err)
		}
	})
}

// E-rsp-03
func TestCaseE_Rsp03_TxEmpty2xxBodyIsAnSDKError(t *testing.T) {
	// The Go side of the row: an empty body where a result is expected is the
	// SDK's error. Python and Node answer differently (open test files).
	t.Run("E-rsp-03", func(t *testing.T) {
		base, _ := esdkTxServe(t, func(w http.ResponseWriter, r *http.Request, n int) { w.WriteHeader(200) })
		out, err := esdkTxClient(t, Config{BaseURL: base}).Health(context.Background())
		if out != nil || err == nil || !strings.Contains(err.Error(), "decode response body") {
			t.Fatalf("E-rsp-03: out=%v err=%v", out, err)
		}
	})
}

// E-rsp-04
func TestCaseE_Rsp04_TxUnknownFieldIgnored(t *testing.T) {
	t.Run("E-rsp-04", func(t *testing.T) {
		base, _ := esdkTxServe(t, func(w http.ResponseWriter, r *http.Request, n int) {
			esdkTxJSON(w, 200, `{"ok":true,"service":"verdifax","brand_new_field":{"x":1}}`)
		})
		out, err := esdkTxClient(t, Config{BaseURL: base}).Health(context.Background())
		if err != nil || !out.OK || out.Service != "verdifax" {
			t.Fatalf("E-rsp-04: out=%v err=%v", out, err)
		}
	})
}

// E-rsp-05
func TestCaseE_Rsp05_TxEmptyListIsEmptyList(t *testing.T) {
	t.Run("E-rsp-05", func(t *testing.T) {
		base, _ := esdkTxServe(t, func(w http.ResponseWriter, r *http.Request, n int) {
			if strings.HasPrefix(r.URL.Path, "/runs") {
				esdkTxJSON(w, 200, `{"ok":true,"runs":[],"total":0}`)
				return
			}
			esdkTxJSON(w, 200, `{"ok":true,"webhooks":[]}`)
		})
		c := esdkTxClient(t, Config{BaseURL: base})
		hooks, err := c.ListWebhooks(context.Background())
		if err != nil || hooks == nil || len(hooks) != 0 {
			t.Fatalf("E-rsp-05: webhooks=%v err=%v", hooks, err)
		}
		runs, total, err := c.ListRuns(context.Background(), nil)
		if err != nil || len(runs) != 0 || total != 0 {
			t.Fatalf("E-rsp-05: runs=%v total=%d err=%v", runs, total, err)
		}
	})
}

// E-rsp-08
func TestCaseE_Rsp08_TxFewerBatchResultsKeepTheirRowsText(t *testing.T) {
	t.Run("E-rsp-08", func(t *testing.T) {
		_, private, err := GenerateRequestKey()
		if err != nil {
			t.Fatal(err)
		}
		base, rec := esdkTxServe(t, func(w http.ResponseWriter, r *http.Request, n int) {
			esdkTxJSON(w, 200, `{"ok":true,"total":3,"results":[{"index":0,"ok":true},{"index":1,"ok":false,"error":"x"}]}`)
		})
		c := esdkTxClient(t, Config{BaseURL: base, SigningKey: private})
		rows := []ExecuteRequest{*esdkTxRequest(), *esdkTxRequest(), *esdkTxRequest()}
		for i := range rows {
			rows[i].PayloadText = string(rune('a' + i))
		}
		// Since the E-batch-11 fix a short answer cannot be paired with the
		// rows sent, so it is an error rather than a partial result.
		out, err := c.ExecuteBatch(context.Background(), rows)
		if err == nil || out != nil || !strings.Contains(err.Error(), "2 results for the 3 runs") {
			t.Fatalf("E-rsp-08: out=%v err=%v", out, err)
		}
		var sent struct {
			Runs []struct {
				SignedRequest string `json:"signed_request"`
			} `json:"runs"`
		}
		if err := json.Unmarshal(rec.all()[0].Body, &sent); err != nil || len(sent.Runs) != 3 {
			t.Fatalf("E-rsp-08: sent %v err=%v", sent, err)
		}
		if sent.Runs[0].SignedRequest == sent.Runs[1].SignedRequest {
			t.Fatal("E-rsp-08: rows share one signed text")
		}
	})
}

// ── User agent ──────────────────────────────────────────────────────────────

// E-ua-03
func TestCaseE_Ua03_TxUserAgentEnvSetOrEmpty(t *testing.T) {
	t.Run("E-ua-03", func(t *testing.T) {
		base, rec := esdkTxServe(t, func(w http.ResponseWriter, r *http.Request, n int) { esdkTxJSON(w, 200, `{"ok":true}`) })
		esdkTxClearEnv(t)
		t.Setenv("VERDIFAX_BASE_URL", base)
		for _, ua := range []string{"custom/1", ""} {
			t.Setenv("VERDIFAX_USER_AGENT", ua)
			c, err := FromEnv()
			if err != nil {
				t.Fatal(err)
			}
			if _, err := c.Health(context.Background()); err != nil {
				t.Fatal(err)
			}
		}
		seen := rec.all()
		if got := seen[0].Header.Get("User-Agent"); got != "custom/1" {
			t.Fatalf("E-ua-03: set: %q", got)
		}
		if got := seen[1].Header.Get("User-Agent"); got != UserAgent {
			t.Fatalf("E-ua-03: empty: %q, want %q", got, UserAgent)
		}
	})
}

// ── Client-side validation helpers ──────────────────────────────────────────

// E-val-04
// E-val-05
// E-val-06
// E-val-08
func TestCaseE_Val04_05_06_08_TxHex64Refusals(t *testing.T) {
	cases := []struct{ id, value string }{
		{"E-val-04", strings.Repeat("a", 65)},
		{"E-val-05", "g" + strings.Repeat("a", 63)},
		{"E-val-05", "Z" + strings.Repeat("a", 63)},
		{"E-val-06", ""},
		{"E-val-08", strings.Repeat("a", 63) + "é"},
		{"E-val-08", strings.Repeat("a", 63) + "\n"},
		{"E-val-08", strings.Repeat("a", 64) + "\n"},
	}
	for _, tc := range cases {
		t.Run(tc.id, func(t *testing.T) {
			if err := ValidateHex64(tc.value, "program_id"); err == nil {
				t.Fatalf("%s: %q accepted", tc.id, tc.value)
			}
		})
	}
}

// E-val-09
// E-val-10
func TestCaseE_Val09_10_TxRouteIDPrintableASCIIAccepted(t *testing.T) {
	for _, tc := range []struct{ id, value string }{
		{"E-val-09", "a.b"}, {"E-val-09", "a/b"}, {"E-val-09", " ~"}, {"E-val-09", "x:y"},
		{"E-val-10", strings.Repeat("r", 256)},
	} {
		t.Run(tc.id, func(t *testing.T) {
			if err := ValidateRouteID(tc.value); err != nil {
				t.Fatalf("%s: %q refused: %v", tc.id, tc.value, err)
			}
		})
	}
}

// ── Path parameter encoding ─────────────────────────────────────────────────

// E-path-01
// E-path-02
func TestCaseE_Path01_02_TxShareTokenIsOneEncodedSegment(t *testing.T) {
	for _, tc := range []struct{ id, token, want string }{
		{"E-path-01", "a b/c", "/public/runs/a%20b%2Fc/bundle.json"},
		{"E-path-02", "é", "/public/runs/%C3%A9/bundle.json"},
	} {
		t.Run(tc.id, func(t *testing.T) {
			base, rec := esdkTxServe(t, func(w http.ResponseWriter, r *http.Request, n int) { esdkTxJSON(w, 200, `{}`) })
			c := esdkTxClient(t, Config{BaseURL: base})
			if _, err := c.GetPublicBundleByToken(context.Background(), tc.token); err != nil {
				t.Fatal(err)
			}
			if got := rec.all()[0].URI; got != tc.want {
				t.Fatalf("%s: path %q, want %q", tc.id, got, tc.want)
			}
		})
	}
}

// E-path-05
func TestCaseE_Path05_TxCustomerIDsNeverChangeTheRoute(t *testing.T) {
	t.Run("E-path-05", func(t *testing.T) {
		base, rec := esdkTxServe(t, func(w http.ResponseWriter, r *http.Request, n int) { esdkTxJSON(w, 200, `{"ok":true}`) })
		c := esdkTxClient(t, Config{BaseURL: base})
		req := esdkTxRequest()
		req.RouteID = "../x/y:z"
		req.Job = &JobLink{JobID: "..", StepID: "a:b.c"}
		_, _ = c.Execute(context.Background(), req)
		seen := rec.all()
		if len(seen) != 1 || seen[0].URI != "/execute" {
			t.Fatalf("E-path-05: requests %v", seen)
		}
		if !bytes.Contains(seen[0].Body, []byte(`"route_id":"../x/y:z"`)) || !bytes.Contains(seen[0].Body, []byte(`"job_id":".."`)) {
			t.Fatalf("E-path-05: body %s", seen[0].Body)
		}
	})
}
