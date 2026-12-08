package verdifax

// Case list group e_sdk: findings of the test phase that are now fixed.
// Each test first ran in a caselist_open file, failed there, and moved here
// with its fix.

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// E-path-03
// E-pub-09
func TestCaseE_Path03_Pub09_DotShareTokenRefusedBeforeSending(t *testing.T) {
	var sent atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sent.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{}`))
	}))
	defer srv.Close()
	c, err := NewClient(Config{BaseURL: srv.URL, MaxRetries: -1})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	for _, token := range []string{".", ".."} {
		calls := map[string]func() error{
			"bundle":  func() error { _, err := c.GetPublicBundleByToken(ctx, token); return err },
			"receipt": func() error { _, err := c.GetPublicReceiptByToken(ctx, token); return err },
			"signoff": func() error { _, err := c.GetPublicSignOffByToken(ctx, token); return err },
			"pdf": func() error {
				return c.DownloadPublicAuditPDFWithOptions(ctx, token, FormatBrief, AuditPDFOptions{}, &bytes.Buffer{})
			},
		}
		for name, call := range calls {
			err := call()
			if err == nil || !strings.Contains(err.Error(), "token cannot be . or ..") {
				t.Fatalf("%s with token %q: err %v, want the dot-token refusal", name, token, err)
			}
		}
	}
	if n := sent.Load(); n != 0 {
		t.Fatalf("%d requests were sent for a dot token, want none", n)
	}
}

// ── Transport and errors (part shadowpar) ───────────────────────────────────

// E-par-07 (case-list correction): Config.MaxRetries 0 means
// DefaultMaxRetries, as client.go documents; a negative value turns retries
// off. FromEnv maps VERDIFAX_MAX_RETRIES=0 to off.
func TestCaseE_Par07_FixedMaxRetriesZeroIsTheDocumentedDefault(t *testing.T) {
	t.Run("E-par-07", func(t *testing.T) {
		for _, tc := range []struct {
			retries, tries int
		}{{0, DefaultMaxRetries + 1}, {-1, 1}} {
			srv, seen := esdkSpServer(t, func(i int, w http.ResponseWriter, r *http.Request) { esdkSpJSON(w, 503, `{"error":"busy"}`) })
			c := esdkSpClient(t, Config{BaseURL: srv.URL, MaxRetries: tc.retries, RetryBaseDelay: time.Nanosecond})
			_, _ = c.Health(context.Background())
			if n := len(seen.list()); n != tc.tries {
				t.Fatalf("E-par-07: MaxRetries %d made %d tries, want %d", tc.retries, n, tc.tries)
			}
		}
	})
}

// E-par-08 (case-list correction): Config.RetryBaseDelay 0 means
// DefaultRetryBaseDelay, as client.go documents.
func TestCaseE_Par08_FixedRetryBaseDelayZeroIsTheDocumentedDefault(t *testing.T) {
	t.Run("E-par-08", func(t *testing.T) {
		c := esdkSpClient(t, Config{BaseURL: "http://127.0.0.1:9", RetryBaseDelay: 0})
		retry, isRetry := c.httpClient.Transport.(*retryTransport)
		if !isRetry || retry.baseDelay != DefaultRetryBaseDelay {
			t.Fatalf("E-par-08: transport %#v, want a retry transport with the %v default", c.httpClient.Transport, DefaultRetryBaseDelay)
		}
	})
}

// E-par-14
func TestCaseE_Par14_FixedFromEnvTakesOverrides(t *testing.T) {
	t.Run("E-par-14", func(t *testing.T) {
		t.Setenv("VERDIFAX_BASE_URL", "http://env.invalid")
		t.Setenv("VERDIFAX_API_KEY", "env-key")
		t.Setenv("VERDIFAX_USER_AGENT", "env-agent/1")
		c, err := FromEnv(Config{BaseURL: "http://arg.invalid", APIKey: "arg-key", Timeout: 2 * time.Second})
		if err != nil {
			t.Fatal(err)
		}
		if c.baseURL != "http://arg.invalid" || c.apiKey != "arg-key" || c.userAgent != "env-agent/1" {
			t.Fatalf("E-par-14: base %q key %q agent %q, want the overrides to beat the env field by field", c.baseURL, c.apiKey, c.userAgent)
		}
		plain, err := FromEnv()
		if err != nil || plain.baseURL != "http://env.invalid" || plain.apiKey != "env-key" {
			t.Fatalf("E-par-14: FromEnv() base %q key %q err %v", plain.baseURL, plain.apiKey, err)
		}
		if _, err := FromEnv(Config{}, Config{}); err == nil {
			t.Fatal("E-par-14: two overrides were accepted")
		}
	})
}

// E-par-15
func TestCaseE_Par15_FixedStageOnTheError(t *testing.T) {
	t.Run("E-par-15", func(t *testing.T) {
		srv, _ := esdkSpServer(t, func(i int, w http.ResponseWriter, r *http.Request) {
			esdkSpJSON(w, 422, `{"error":"denied by policy","error_stage":"PEPG","record_hash":"`+strings.Repeat("a", 64)+`"}`)
		})
		c := esdkSpClient(t, Config{BaseURL: srv.URL, APIKey: "k"})
		_, err := c.Health(context.Background())
		var apiErr *APIError
		if !errors.As(err, &apiErr) || apiErr.ErrorStage != "PEPG" || apiErr.Message != "denied by policy" {
			t.Fatalf("E-par-15: err %#v, want ErrorStage PEPG", err)
		}
	})
}

// E-par-17
func TestCaseE_Par17_FixedMessageThenDetail(t *testing.T) {
	t.Run("E-par-17", func(t *testing.T) {
		bodies := []string{`{"message":"from message"}`, `{"detail":"from detail"}`, `{"error":"from error","message":"m"}`, `{"other":1}`}
		srv, _ := esdkSpServer(t, func(i int, w http.ResponseWriter, r *http.Request) { esdkSpJSON(w, 400, bodies[i]) })
		c := esdkSpClient(t, Config{BaseURL: srv.URL, APIKey: "k"})
		for _, want := range []string{"from message", "from detail", "from error", `{"other":1}`} {
			_, err := c.Health(context.Background())
			var apiErr *APIError
			if !errors.As(err, &apiErr) || apiErr.Message != want {
				t.Fatalf("E-par-17: err %v, want message %q", err, want)
			}
		}
	})
}

// E-par-18
func TestCaseE_Par18_FixedErrorBodyReadable(t *testing.T) {
	t.Run("E-par-18", func(t *testing.T) {
		body := `{"error":"trial_quota_exceeded","error_code":"TRIAL_QUOTA","limit":5000,"used":5000}`
		statuses := []int{429, 401, 404}
		srv, _ := esdkSpServer(t, func(i int, w http.ResponseWriter, r *http.Request) { esdkSpJSON(w, statuses[i], body) })
		c := esdkSpClient(t, Config{BaseURL: srv.URL, APIKey: "k", MaxRetries: -1})
		for range statuses {
			_, err := c.Health(context.Background())
			var got string
			var apiErr *APIError
			var authErr *AuthError
			var notFound *NotFoundError
			switch {
			case errors.As(err, &apiErr):
				got = apiErr.Body()
			case errors.As(err, &authErr):
				got = authErr.Body()
			case errors.As(err, &notFound):
				got = notFound.Body()
			}
			var fields map[string]any
			if json.Unmarshal([]byte(got), &fields) != nil || fields["error_code"] != "TRIAL_QUOTA" {
				t.Fatalf("E-par-18: err %v, body %q", err, got)
			}
		}
	})
}

// E-par-22
func TestCaseE_Par22_FixedValidationErrorType(t *testing.T) {
	t.Run("E-par-22", func(t *testing.T) {
		var validation *ValidationError
		if err := ValidateHex64("nothex", "program_id"); !errors.As(err, &validation) {
			t.Fatalf("E-par-22: ValidateHex64 gave %T", err)
		}
		srv, seen := esdkSpServer(t, func(i int, w http.ResponseWriter, r *http.Request) { esdkSpJSON(w, 200, `{}`) })
		c := esdkSpClient(t, Config{BaseURL: srv.URL, APIKey: "k"})
		_, err := c.Execute(context.Background(), &ExecuteRequest{PayloadText: "p", ProgramID: "A", RouteID: "r", RegistryRecordHash: "b"})
		if !errors.As(err, &validation) || err.Error() != "verdifax: program_id must be 64 hex characters (got 1)" || len(seen.list()) != 0 {
			t.Fatalf("E-par-22: Execute gave %T %v", err, err)
		}
		// An answer the client cannot read is not a validation error.
		_, err = c.ExecuteBatch(context.Background(), []ExecuteRequest{{PayloadText: "p", ProgramID: strings.Repeat("a", 64), RouteID: "r", RegistryRecordHash: strings.Repeat("b", 64)}})
		if err == nil || errors.As(err, &validation) {
			t.Fatalf("E-par-22: a bad answer gave %T %v", err, err)
		}
	})
}

// ── Methods (parts m1 and m2) ───────────────────────────────────────────────

// E-exec-18
func TestCaseE_Exec18_FixedAttestedContextTypoRefused(t *testing.T) {
	t.Run("E-exec-18", func(t *testing.T) {
		s := esdkM1Serve(t, esdkM1Answer(200, esdkM1OK))
		c := esdkM1Client(t, s, Config{})
		req := esdkM1Attest()
		req.AttestedContext = map[string]any{"actor_idd": "a"}
		_, err := c.Attest(context.Background(), req)
		var validation *ValidationError
		if !errors.As(err, &validation) || len(s.requests()) != 0 {
			t.Fatalf("E-exec-18: err=%v, %d requests sent", err, len(s.requests()))
		}
		req.AttestedContext = map[string]any{"actor_id": "a", "client_name": "Claude"}
		if _, err := c.Attest(context.Background(), req); err != nil {
			t.Fatalf("E-exec-18: known keys refused: %v", err)
		}
	})
}

// E-batch-11
func TestCaseE_Batch11_FixedShortOrOutOfOrderBatchAnswerReported(t *testing.T) {
	for name, answer := range map[string]string{
		"short":        `{"ok":true,"results":[{"index":0,"ok":true}]}`,
		"out of order": `{"ok":true,"results":[{"index":1,"ok":true},{"index":0,"ok":true},{"index":2,"ok":true}]}`,
		"null row":     `{"ok":true,"results":[null,{"index":1,"ok":true},{"index":2,"ok":true}]}`,
		"no results":   `{"ok":true}`,
	} {
		t.Run("E-batch-11 "+name, func(t *testing.T) {
			s := esdkM1Serve(t, esdkM1Answer(200, answer))
			c := esdkM1Client(t, s, Config{})
			out, err := c.ExecuteBatch(context.Background(), []ExecuteRequest{esdkM1Row(), esdkM1Row(), esdkM1Row()})
			if err == nil {
				t.Fatalf("E-batch-11: 3 rows sent, %d results returned with no error", len(out.Results))
			}
		})
	}
	t.Run("E-batch-11 whole answer", func(t *testing.T) {
		s := esdkM1Serve(t, esdkM1Answer(200, `{"ok":true,"results":[{"index":0,"ok":true},{"index":1,"ok":false,"error":"x"},{"index":2,"ok":true}]}`))
		out, err := esdkM1Client(t, s, Config{}).ExecuteBatch(context.Background(), []ExecuteRequest{esdkM1Row(), esdkM1Row(), esdkM1Row()})
		if err != nil || len(out.Results) != 3 || out.Results[1].OK {
			t.Fatalf("E-batch-11: out=%+v err=%v", out, err)
		}
	})
}

// E-mjob-13
func TestCaseE_Mjob13_FixedNilStepOptionRefused(t *testing.T) {
	t.Run("E-mjob-13", func(t *testing.T) {
		s := esdkM1Serve(t, esdkM1Answer(200, esdkM1OK))
		c := esdkM1Client(t, s, Config{})
		job, _ := c.Job("j")
		var err error
		func() {
			defer func() {
				if p := recover(); p != nil {
					t.Fatalf("E-mjob-13: Step with a nil option panicked: %v", p)
				}
			}()
			_, err = job.Step(context.Background(), "s", esdkM1Attest(), nil)
		}()
		var validation *ValidationError
		if !errors.As(err, &validation) || len(s.requests()) != 0 {
			t.Fatalf("E-mjob-13: err %v, %d requests", err, len(s.requests()))
		}
	})
}

// E-runs-23
func TestCaseE_Runs23_FixedVerifyRunStageErrorKeepsReason(t *testing.T) {
	t.Run("E-runs-23", func(t *testing.T) {
		s := esdkM1Serve(t, esdkM1Answer(200, `{"ok":true,"verified":false,"reason":"run ended in a stage error"}`))
		c := esdkM1Client(t, s, Config{})
		out, err := c.VerifyRun(context.Background(), 3)
		if err != nil || !out.OK || out.Verified || out.RecomputedHash != "" || out.Reason != "run ended in a stage error" {
			t.Fatalf("E-runs-23: out=%+v err=%v", out, err)
		}
	})
}

// E-runs-38
func TestCaseE_Runs38_FixedReportWithNoReportKeyIsError(t *testing.T) {
	t.Run("E-runs-38", func(t *testing.T) {
		for _, body := range []string{`{"ok":true}`, `{"ok":true,"report":null}`, `{"ok":true,"report":"text"}`} {
			s := esdkM1Serve(t, esdkM1Answer(200, body))
			report, err := esdkM1Client(t, s, Config{}).GetRunReport(context.Background(), 3)
			if err == nil || !strings.Contains(err.Error(), "report") {
				t.Fatalf("E-runs-38: %s gave report=%v err=%v", body, report, err)
			}
		}
		s := esdkM1Serve(t, esdkM1Answer(200, `{"ok":true,"report":{"run_id":3}}`))
		if report, err := esdkM1Client(t, s, Config{}).GetRunReport(context.Background(), 3); err != nil || report["run_id"] == nil {
			t.Fatalf("E-runs-38: report=%v err=%v", report, err)
		}
	})
}

// E-runs-48
func TestCaseE_Runs48_FixedNilWriterRefusedBeforeSending(t *testing.T) {
	t.Run("E-runs-48", func(t *testing.T) {
		s := esdkM1Serve(t, func(_ int, w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte("%PDF-1.7\n"))
		})
		c := esdkM1Client(t, s, Config{})
		var err error
		func() {
			defer func() {
				if p := recover(); p != nil {
					t.Fatalf("E-runs-48: %d requests sent, then panic: %v", len(s.requests()), p)
				}
			}()
			err = c.DownloadAuditPDF(context.Background(), 5, "", nil)
		}()
		var validation *ValidationError
		if !errors.As(err, &validation) || len(s.requests()) != 0 {
			t.Fatalf("E-runs-48: err=%v, %d requests", err, len(s.requests()))
		}
	})
}

// E-sum-06
func TestCaseE_Sum06_FixedHeadWithAccount0Or01IsRefused(t *testing.T) {
	t.Run("E-sum-06", func(t *testing.T) {
		for _, account := range []string{"account-0", "account-01", "account-"} {
			head := `{"format":"verdifax.feed-head.v1","account":"` + account + `","sequence":4,` +
				`"head_hash":"` + strings.Repeat("d", 64) + `","head_statement_hash":"` + strings.Repeat("e", 64) + `",` +
				`"stated_at":"2026-12-01T00:00:00Z"}`
			s := esdkM2Fixed(t, 200, head)
			if _, err := esdkM2Client(t, s, nil).GetSummaryHead(context.Background(), 3); err == nil {
				t.Fatalf("head with %s accepted", account)
			}
		}
	})
}

// E-adm-19
func TestCaseE_Adm19_FixedAnEraseAnswerWithNoReceiptIsAnError(t *testing.T) {
	t.Run("E-adm-19", func(t *testing.T) {
		for _, body := range []string{`{"ok":true}`, `{"ok":true,"deletion_receipt":null}`} {
			s := esdkM2Fixed(t, 200, body)
			got, err := esdkM2Client(t, s, nil).AdminErase(context.Background(), &AdminEraseRequest{RunID: 42, FieldPath: "payload", CiphertextHash: esdkM2H})
			if err == nil || !strings.Contains(err.Error(), "deletion_receipt") {
				t.Fatalf("%s: receipt %+v err %v", body, got, err)
			}
		}
	})
}

// E-mpar-10
func TestCaseE_Mpar10_FixedAnOriginHashInAMapOfStringsIsRefused(t *testing.T) {
	t.Run("E-mpar-10", func(t *testing.T) {
		s := esdkM2Serve(t, func(*http.Request, []byte, int) (int, string, map[string]string) {
			return 200, esdkM2RunAnswer, nil
		})
		for _, origin := range []any{
			map[string]string{"source_ip_hash": string(esdkM2H)},
			map[string]any{"user_agent_hash": string(esdkM2H)},
		} {
			_, err := esdkM2Client(t, s, nil).Execute(context.Background(), &ExecuteRequest{
				PayloadText: "p", ProgramID: esdkM2P, RouteID: "r", RegistryRecordHash: esdkM2R,
				RequestSubstance: map[string]any{"origin": origin},
			})
			if err == nil || len(s.sent()) != 0 {
				t.Fatalf("origin %#v: err %v, sent %d", origin, err, len(s.sent()))
			}
		}
	})
}

// E-mpar-11
func TestCaseE_Mpar11_FixedEveryPathRefusesBothPayloads(t *testing.T) {
	t.Run("E-mpar-11", func(t *testing.T) {
		s := esdkM2Fixed(t, 200, esdkM2RunAnswer)
		c := esdkM2Client(t, s, nil)
		both := ExecuteRequest{Payload: "cA==", PayloadText: "p", ProgramID: esdkM2P, RouteID: "r", RegistryRecordHash: esdkM2R}
		if _, err := c.Execute(context.Background(), &both); err == nil {
			t.Fatal("Execute sent both payloads")
		}
		if _, err := c.ExecuteBatch(context.Background(), []ExecuteRequest{both}); err == nil {
			t.Fatal("ExecuteBatch sent a row with both payloads")
		}
		if _, err := c.VerifyDeterminism(context.Background(), &both); err == nil {
			t.Fatal("VerifyDeterminism sent both payloads")
		}
		if len(s.sent()) != 0 {
			t.Fatalf("sent %d", len(s.sent()))
		}
	})
}

// ── Helpers (part help) ─────────────────────────────────────────────────────

// E-s0-07 (case-list correction)
// E-hpar-18 (case-list correction)
// CRESReceiptFields.EngineVersion "" means CRESEngineVersion, as section0.go
// documents ("EngineVersion defaults to CRESEngineVersion").
func TestCaseE_s007_FixedCRESEmptyEngineVersionIsTheDocumentedDefault(t *testing.T) {
	for _, id := range []string{"E-s0-07", "E-hpar-18"} {
		t.Run(id, func(t *testing.T) {
			f := CRESReceiptFields{EnvelopeID: "e", FieldPath: "f", DeletionClock: esdkHpSignedAt, ActorID: "a",
				CiphertextHashAtShred: strings.Repeat("c", 64), DSARReference: "r"}
			got, err := CRESReceiptHash(f)
			want := esdkHpSHA(strings.Join([]string{"verdifax.cres.v1", "e", "f", esdkHpSignedAt, "a", strings.Repeat("c", 64), "r", CRESEngineVersion}, "|"))
			if err != nil || got != want {
				t.Fatalf("engine_version \"\" did not hash as %s: got %s want %s", CRESEngineVersion, got, want)
			}
		})
	}
}

// E-wbh-07 (case-list correction)
// E-hpar-10 (case-list correction)
// VerifyWebhook tolerance 0 means DefaultWebhookTolerance, 300 seconds, as
// signals.go documents.
func TestCaseE_wbh07_FixedToleranceZeroIsTheDocumentedDefault(t *testing.T) {
	for _, id := range []string{"E-wbh-07", "E-hpar-10"} {
		t.Run(id, func(t *testing.T) {
			body := `{"id":"msg_1"}`
			for offset, ok := range map[int64]bool{1: true, 300: true, -300: true, 301: false, -301: false} {
				stamp := strconv.FormatInt(esdkHpNow-offset, 10)
				_, err := VerifyWebhook(esdkHpDelivery(stamp, "msg_1", body), []byte(body), esdkHpSecret, 0, time.Unix(esdkHpNow, 0))
				if (err == nil) != ok {
					t.Fatalf("tolerance 0, %d s off: err %v, want accepted %v", offset, err, ok)
				}
			}
		})
	}
}

// E-hpar-11 (case-list correction): FollowSignalsOptions.Wait 0 means 25
// seconds, as signals.go documents.
func TestCaseE_hpar11_FixedFollowWithWaitZeroIsTheDocumentedDefault(t *testing.T) {
	t.Run("E-hpar-11", func(t *testing.T) {
		c, seen := esdkHpFeed(t, `{"events":[{"id":"account-7/1","data":{"kind":"run.refused","sequence":1,"event_hash":"`+strings.Repeat("f", 64)+`","entry":{}}}],"next_after":1,"newest":1}`)
		_ = c.FollowSignals(context.Background(), 0, &FollowSignalsOptions{Wait: 0}, func(SignalEvent) error { return ErrStopFollowing })
		if len(*seen) == 0 || (*seen)[0] != "after=0&wait=25" {
			t.Fatalf("follow with Wait 0 sent %v, want the documented 25 seconds", *seen)
		}
	})
}

// E-feed-15
// E-hpar-13
func TestCaseE_feed15_FixedPageWithNoEventsListRefused(t *testing.T) {
	for _, id := range []string{"E-feed-15", "E-hpar-13"} {
		t.Run(id, func(t *testing.T) {
			for _, page := range []string{`{"next_after":0,"newest":0}`, `{"events":null,"next_after":0,"newest":0}`} {
				c, _ := esdkHpFeed(t, page)
				if _, err := c.GetSignals(context.Background(), &GetSignalsOptions{}); err == nil {
					t.Fatalf("%s was accepted", page)
				}
			}
			c, _ := esdkHpFeed(t, `{"events":[],"next_after":0,"newest":0}`)
			if page, err := c.GetSignals(context.Background(), &GetSignalsOptions{}); err != nil || len(page.Events) != 0 {
				t.Fatalf("an empty page: %+v %v", page, err)
			}
		})
	}
}

// E-hpar-14
func TestCaseE_hpar14_FixedMalformedHeadRefused(t *testing.T) {
	good := map[string]any{
		"format": "verdifax.feed-head.v1", "account": "account-7", "sequence": 3,
		"head_hash": strings.Repeat("d", 64), "head_statement_hash": strings.Repeat("e", 64),
		"stated_at": "2026-12-01T00:00:00Z", "anchor": map[string]any{"log_index": 1},
	}
	page := func(head any) string {
		raw, _ := json.Marshal(map[string]any{"events": []any{}, "next_after": 3, "newest": 3, "head": head})
		return string(raw)
	}
	with := func(name string, value any) map[string]any {
		out := map[string]any{}
		for k, v := range good {
			out[k] = v
		}
		if value == nil {
			delete(out, name)
		} else {
			out[name] = value
		}
		return out
	}
	t.Run("E-hpar-14", func(t *testing.T) {
		bad := []any{
			map[string]any{"format": "nope"}, map[string]any{},
			with("format", nil), with("account", "account-0"), with("sequence", 0),
			with("head_hash", "zz"), with("head_statement_hash", nil), with("stated_at", ""), with("anchor", "text"),
		}
		for _, head := range bad {
			c, _ := esdkHpFeed(t, page(head))
			if _, err := c.GetSignals(context.Background(), &GetSignalsOptions{After: 3}); err == nil {
				t.Fatalf("head %v was accepted", head)
			}
		}
		for _, head := range []any{good, nil, with("anchor", nil)} {
			c, _ := esdkHpFeed(t, page(head))
			if _, err := c.GetSignals(context.Background(), &GetSignalsOptions{After: 3}); err != nil {
				t.Fatalf("head %v was refused: %v", head, err)
			}
		}
	})
}

// E-hpar-15
func TestCaseE_hpar15_FixedSignOffWithNoEntrySkipped(t *testing.T) {
	t.Run("E-hpar-15", func(t *testing.T) {
		events := []SignalEvent{
			{ID: "1", Data: SignalData{Kind: SignalRunSealed, Entry: json.RawMessage(`{"run_id":5,"signoff_required":true}`)}},
			{ID: "2", Data: SignalData{Kind: SignalSignOffRecorded}},
			{ID: "3", Data: SignalData{Kind: SignalSignOffRecorded, Entry: json.RawMessage(`null`)}},
		}
		got, err := PendingSignOffs(events)
		if err != nil || len(got) != 1 || got[0] != 5 {
			t.Fatalf("got %v, err %v", got, err)
		}
	})
}

// E-rif-14
// E-hpar-16
func TestCaseE_rif14_FixedJSONNullHistoryRefused(t *testing.T) {
	raw, _ := os.ReadFile("testdata/sdk-rule-in-force-vector.json")
	var vector struct {
		Cases []struct {
			Document json.RawMessage `json:"document"`
		} `json:"cases"`
	}
	_ = json.Unmarshal(raw, &vector)
	for _, id := range []string{"E-rif-14", "E-hpar-16"} {
		t.Run(id, func(t *testing.T) {
			for _, history := range []string{"null", "{}", `"x"`} {
				_, err := RuleInForce(vector.Cases[0].Document, []byte(history))
				var validation *ValidationError
				if !errors.As(err, &validation) {
					t.Fatalf("history %s: err %v", history, err)
				}
			}
			if _, err := RuleInForce(vector.Cases[0].Document, []byte("[]")); err != nil {
				var validation *ValidationError
				if errors.As(err, &validation) {
					t.Fatalf("an empty list was refused as input: %v", err)
				}
			}
		})
	}
}

// E-hpar-17 (case-list correction): StopAccountOptions Signoffs and
// Webhooks "" mean the defaults, accept and continue, as account_stop.go
// documents.
func TestCaseE_hpar17_FixedEmptyScopeIsTheDocumentedDefault(t *testing.T) {
	t.Run("E-hpar-17", func(t *testing.T) {
		empty, err := AccountStopSubject(StopActionStop, 1, "", "", 0, "")
		explicit, explicitErr := AccountStopSubject(StopActionStop, 1, StopSignoffsAccept, StopWebhooksContinue, 0, "")
		if err != nil || explicitErr != nil || empty != explicit {
			t.Fatalf("scope \"\" gave %q (%v), want the defaults %q", empty, err, explicit)
		}
	})
}

// E-hmac-04
func TestCaseE_hmac04_FixedInvalidUTF8IdentifierRefused(t *testing.T) {
	t.Run("E-hmac-04", func(t *testing.T) {
		key := []byte(strings.Repeat("k", 32))
		var validation *ValidationError
		if got, err := HMACSHA256Reference(key, "bad \xff"); !errors.As(err, &validation) {
			t.Fatalf("invalid UTF-8 identifier hashed: %s %v", got, err)
		}
		if _, err := HMACSHA256Reference(key, "caf\u00e9"); err != nil {
			t.Fatalf("a non-ASCII identifier was refused: %v", err)
		}
	})
}

// E-sign-10
// E-hpar-20
func TestCaseE_sign10_FixedInvalidUTF8SignedFieldRefused(t *testing.T) {
	for _, id := range []string{"E-sign-10", "E-hpar-20"} {
		t.Run(id, func(t *testing.T) {
			key := SigningKey(make([]byte, 32))
			for _, req := range []*ExecuteRequest{
				{Payload: "bad \xff", ProgramID: esdkHpProgram, RouteID: "r", RegistryRecordHash: esdkHpRecord},
				{PayloadText: "p", ProgramID: esdkHpProgram, RouteID: "r\xc3", RegistryRecordHash: esdkHpRecord},
				{PayloadText: "p", ProgramID: esdkHpProgram, RouteID: "r", RegistryRecordHash: esdkHpRecord,
					AttestedContext: map[string]any{"actor_id": "a\xff"}},
			} {
				var validation *ValidationError
				if _, err := SignRequest(key, req, nil); !errors.As(err, &validation) {
					t.Fatalf("%+v was signed (as U+FFFD), not refused: %v", req, err)
				}
			}
		})
	}
}

// E-sign-11 (rule 9: Go refuses as Python now does)
func TestCaseE_sign11_FixedSignRequestNeedsAProgramID(t *testing.T) {
	t.Run("E-sign-11", func(t *testing.T) {
		_, err := SignRequest(SigningKey(make([]byte, 32)), &ExecuteRequest{PayloadText: "p", RouteID: "r", RegistryRecordHash: esdkHpRecord}, nil)
		var validation *ValidationError
		if !errors.As(err, &validation) || !strings.Contains(err.Error(), "program_id") {
			t.Fatalf("err %v, want a validation error naming program_id", err)
		}
	})
}

// E-pre-06
// E-hpar-03
// The functions that return an error refuse a zero byte. The preimage
// builders with no error result keep their v1 signatures; their Checked
// forms refuse it (TestCaseE_pre06_FixedCheckedPreimagesRefuseAZeroByte).
func TestCaseE_pre06_FixedZeroByteRefusedWhereAnErrorCanBeReturned(t *testing.T) {
	for _, id := range []string{"E-pre-06", "E-hpar-03"} {
		t.Run(id, func(t *testing.T) {
			key := SigningKey(make([]byte, 32))
			if _, err := PolicyActivationApproval(key, "c\x00", strings.Repeat("a", 64), strings.Repeat("0", 64), nil); err == nil {
				t.Fatal("PolicyActivationApproval signed a chain_id holding a zero byte")
			}
			if _, err := PolicyActivationApproval(key, "c", strings.Repeat("a", 64), strings.Repeat("0", 64), &SignRequestOptions{Nonce: "n\x00"}); err == nil {
				t.Fatal("PolicyActivationApproval signed a nonce holding a zero byte")
			}
			req := &ExecuteRequest{PayloadText: "p", ProgramID: esdkHpProgram, RouteID: "r", RegistryRecordHash: esdkHpRecord}
			if _, err := SignRequest(key, req, &SignRequestOptions{SignedAt: "2026\x00"}); err == nil {
				t.Fatal("SignRequest signed a signed_at holding a zero byte")
			}
			bad := *req
			bad.RouteID = "r\x00x"
			if _, err := SignRequest(key, &bad, nil); err == nil {
				t.Fatal("SignRequest signed a route_id holding a zero byte")
			}
		})
	}
}

// E-hpar-01 (case-list correction): SigningKey is the 32 raw bytes, or the
// 64 bytes of an ed25519.PrivateKey, as signing.go documents against the
// other SDKs; a 64-byte key whose halves do not match is refused.
func TestCaseE_hpar01_FixedSixtyFourByteKeyIsDocumented(t *testing.T) {
	t.Run("E-hpar-01", func(t *testing.T) {
		seed := make([]byte, 32)
		full := ed25519.NewKeyFromSeed(seed)
		req := &ExecuteRequest{PayloadText: "x", ProgramID: esdkHpProgram, RouteID: "r", RegistryRecordHash: esdkHpRecord}
		opts := &SignRequestOptions{SignedAt: esdkHpSignedAt, Nonce: esdkHpNonce}
		short, err32 := SignRequest(SigningKey(seed), req, opts)
		long, err64 := SignRequest(SigningKey(full), req, opts)
		if err32 != nil || err64 != nil || short.Signature != long.Signature {
			t.Fatalf("32 and 64 byte forms of one key: %v %v", err32, err64)
		}
		mismatched := append([]byte{}, full...)
		mismatched[40] ^= 1
		if _, err := SignRequest(SigningKey(mismatched), req, opts); err == nil {
			t.Fatal("a 64-byte key whose halves do not match was accepted")
		}
	})
}

// E-hpar-19
func TestCaseE_hpar19_FixedSignedTextKeepsTheRawCharacters(t *testing.T) {
	t.Run("E-hpar-19", func(t *testing.T) {
		signer, public := esdkHpSigner(t)
		env, err := signer.signTextAt(&ExecuteRequest{PayloadText: "<&>", ProgramID: esdkHpProgram, RouteID: "r", RegistryRecordHash: esdkHpRecord}, esdkHpSignedAt, esdkHpNonce)
		if err != nil || !strings.Contains(env.SignedRequest, `"payload_text":"<&>"`) || strings.HasSuffix(env.SignedRequest, "\n") {
			t.Fatalf("Go signs %q (err %v); Python and Node sign the raw characters", env.SignedRequest, err)
		}
		pre := requestSignaturePreimageV2(esdkHpSHA(env.SignedRequest), esdkHpSHA("<&>"), esdkHpProgram, "r", esdkHpRecord, "", nil, esdkHpSignedAt, esdkHpNonce)
		sig, _ := base64.StdEncoding.DecodeString(env.RequestSignature.Signature)
		if !ed25519.Verify(public, pre, sig) {
			t.Fatal("the signature does not cover the exact text sent")
		}
	})
}

// E-hpar-24 (case-list correction): a step that succeeds with neither a
// record_hash nor a manifest hash returns the response and an error
// together, as jobs.go documents.
func TestCaseE_hpar24_FixedSuccessWithNoHashIsTheDocumentedShape(t *testing.T) {
	t.Run("E-hpar-24", func(t *testing.T) {
		job := newTestJob(t, answerServer(t, `{"ok":true,"run_id":7}`))
		out, err := job.Step(context.Background(), "one", stepRequest())
		if err == nil || out == nil || out.RunID != 7 {
			t.Fatalf("out=%+v err=%v, want the response and an error together", out, err)
		}
	})
}

// E-par-04 (decided: each SDK keeps its documented behavior; sdk-parity.json
// notes client_api_key). NewClient with no APIKey does not read
// VERDIFAX_API_KEY; FromEnv does.
func TestCaseE_Par04_FixedNewClientIgnoresTheEnvKeyFromEnvReadsIt(t *testing.T) {
	t.Run("E-par-04", func(t *testing.T) {
		t.Setenv("VERDIFAX_API_KEY", "env-key")
		srv, seen := esdkSpServer(t, func(i int, w http.ResponseWriter, r *http.Request) { esdkSpJSON(w, 200, `{"status":"ok"}`) })
		c := esdkSpClient(t, Config{BaseURL: srv.URL})
		if _, err := c.Health(context.Background()); err != nil {
			t.Fatal(err)
		}
		if v := seen.list()[0].Header.Get(HeaderAPIKey); v != "" {
			t.Fatalf("NewClient with no APIKey sent key %q, want none (Go's documented constructor)", v)
		}
		t.Setenv("VERDIFAX_BASE_URL", srv.URL)
		fromEnv, err := FromEnv()
		if err != nil {
			t.Fatal(err)
		}
		if _, err := fromEnv.Health(context.Background()); err != nil {
			t.Fatal(err)
		}
		if v := seen.list()[1].Header.Get(HeaderAPIKey); v != "env-key" {
			t.Fatalf("FromEnv sent key %q, want the VERDIFAX_API_KEY value", v)
		}
	})
}

// E-par-12 (decided: Go keeps its documented total timeout; sdk-parity.json
// notes request_timeout). Config.Timeout covers every try of a request.
func TestCaseE_Par12_FixedTimeoutCoversEveryTry(t *testing.T) {
	t.Run("E-par-12", func(t *testing.T) {
		srv, seen := esdkSpServer(t, func(i int, w http.ResponseWriter, r *http.Request) {
			select {
			case <-time.After(150 * time.Millisecond):
			case <-r.Context().Done():
			}
			esdkSpJSON(w, 503, `{"error":"busy"}`)
		})
		c := esdkSpClient(t, Config{BaseURL: srv.URL, Timeout: 400 * time.Millisecond, MaxRetries: 5, RetryBaseDelay: time.Nanosecond})
		start := time.Now()
		_, err := c.Health(context.Background())
		elapsed := time.Since(start)
		if err == nil {
			t.Fatal("a GET that kept failing returned no error")
		}
		// Each try its own 400 ms would allow 6 tries of 150 ms, 900 ms in
		// all. One 400 ms limit over every try stops it at about 3.
		if elapsed > 750*time.Millisecond {
			t.Fatalf("the GET took %v, more than the one Timeout of 400ms allows", elapsed)
		}
		if n := len(seen.list()); n > 3 {
			t.Fatalf("the GET was tried %d times within one 400ms Timeout, want 3 or fewer", n)
		}
	})
}

// esdkFxDelivery is a delivery signed with the HMAC key key over stamp
// exactly as given.
func esdkFxDelivery(key []byte, stamp, id, body string) http.Header {
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(id + "." + stamp + "." + body))
	h := http.Header{}
	h.Set("webhook-id", id)
	h.Set("webhook-timestamp", stamp)
	h.Set("webhook-signature", "v1,"+base64.StdEncoding.EncodeToString(mac.Sum(nil)))
	return h
}

// E-hpar-06 (decided: a header repeated with the same value is read once)
func TestCaseE_hpar06_FixedRepeatedHeaderWithOneValueAccepted(t *testing.T) {
	t.Run("E-hpar-06", func(t *testing.T) {
		now := time.Unix(esdkHpNow, 0)
		stamp := strconv.FormatInt(esdkHpNow, 10)
		body := `{"id":"msg_1"}`
		same := esdkHpDelivery(stamp, "msg_1", body)
		same.Add("webhook-id", "msg_1")
		same.Add("Webhook-Timestamp", stamp)
		if event, err := VerifyWebhook(same, []byte(body), esdkHpSecret, 0, now); err != nil || event == nil {
			t.Fatalf("webhook-id and webhook-timestamp repeated with one value: %v", err)
		}
		differentID := esdkHpDelivery(stamp, "msg_1", body)
		differentID.Add("webhook-id", "msg_2")
		if _, err := VerifyWebhook(differentID, []byte(body), esdkHpSecret, 0, now); err == nil || !strings.Contains(err.Error(), "different values") {
			t.Fatalf("webhook-id with two values: err = %v, want a refusal", err)
		}
		differentStamp := esdkHpDelivery(stamp, "msg_1", body)
		differentStamp.Add("webhook-timestamp", strconv.FormatInt(esdkHpNow+1, 10))
		if _, err := VerifyWebhook(differentStamp, []byte(body), esdkHpSecret, 0, now); err == nil {
			t.Fatal("webhook-timestamp with two values was accepted")
		}
	})
}

// E-hpar-07 (decided: signature lines are joined with a space)
func TestCaseE_hpar07_FixedSignatureLinesJoined(t *testing.T) {
	t.Run("E-hpar-07", func(t *testing.T) {
		now := time.Unix(esdkHpNow, 0)
		stamp := strconv.FormatInt(esdkHpNow, 10)
		body := `{"id":"msg_1"}`
		h := esdkHpDelivery(stamp, "msg_1", body)
		good := h.Get("webhook-signature")
		wrong := "v1," + base64.StdEncoding.EncodeToString(make([]byte, 32))
		h.Set("webhook-signature", wrong)
		h.Add("webhook-signature", good)
		if _, err := VerifyWebhook(h, []byte(body), esdkHpSecret, 0, now); err != nil {
			t.Fatalf("a good signature on the second line was not found: %v", err)
		}
		bad := esdkHpDelivery(stamp, "msg_1", body)
		bad.Set("webhook-signature", wrong)
		bad.Add("webhook-signature", wrong)
		if _, err := VerifyWebhook(bad, []byte(body), esdkHpSecret, 0, now); err == nil {
			t.Fatal("two lines with no matching signature were accepted")
		}
	})
}

// E-hpar-08 (decided: leading zeros allowed, the value must fit an int64)
func TestCaseE_hpar08_FixedLeadingZeroTimestampReadAsItsNumber(t *testing.T) {
	t.Run("E-hpar-08", func(t *testing.T) {
		now := time.Unix(esdkHpNow, 0)
		body := `{"id":"msg_1"}`
		for _, zeros := range []string{"000000", strings.Repeat("0", 20)} {
			stamp := zeros + strconv.FormatInt(esdkHpNow, 10)
			if _, err := VerifyWebhook(esdkHpDelivery(stamp, "msg_1", body), []byte(body), esdkHpSecret, 0, now); err != nil {
				t.Fatalf("a %d-digit timestamp with leading zeros was refused: %v", len(stamp), err)
			}
		}
		old := "000000" + strconv.FormatInt(esdkHpNow-3600, 10)
		if _, err := VerifyWebhook(esdkHpDelivery(old, "msg_1", body), []byte(body), esdkHpSecret, 0, now); err == nil {
			t.Fatal("a leading-zero timestamp an hour old passed the tolerance")
		}
		for _, stamp := range []string{"9223372036854775808", "0099999999999999999999", "+" + strconv.FormatInt(esdkHpNow, 10), "-1"} {
			if _, err := VerifyWebhook(esdkHpDelivery(stamp, "msg_1", body), []byte(body), esdkHpSecret, 0, now); err == nil {
				t.Fatalf("timestamp %q was accepted", stamp)
			}
		}
	})
}

// E-hpar-09 (decided: the secret's base64 may omit its padding)
func TestCaseE_hpar09_FixedUnpaddedSecretAccepted(t *testing.T) {
	t.Run("E-hpar-09", func(t *testing.T) {
		now := time.Unix(esdkHpNow, 0)
		stamp := strconv.FormatInt(esdkHpNow, 10)
		body := `{"id":"msg_1"}`
		for _, n := range []int{31, 32, 33} {
			key := []byte(strings.Repeat("k", n))
			padded := "whsec_" + base64.StdEncoding.EncodeToString(key)
			unpadded := "whsec_" + base64.RawStdEncoding.EncodeToString(key)
			for _, secret := range []string{padded, unpadded} {
				if _, err := VerifyWebhook(esdkFxDelivery(key, stamp, "msg_1", body), []byte(body), secret, 0, now); err != nil {
					t.Fatalf("%d-byte key, secret length %d: %v", n, len(secret), err)
				}
			}
			other := "whsec_" + base64.RawStdEncoding.EncodeToString([]byte(strings.Repeat("j", n)))
			if _, err := VerifyWebhook(esdkFxDelivery(key, stamp, "msg_1", body), []byte(body), other, 0, now); err == nil {
				t.Fatal("an unpadded secret of another key passed the signature check")
			}
		}
		for _, secret := range []string{"whsec_a", "whsec_abcde", "whsec_ab!d", "whsec_", "whsec_ab=c", "a2tr"} {
			if _, err := VerifyWebhook(esdkHpDelivery(stamp, "msg_1", body), []byte(body), secret, 0, now); err == nil {
				t.Fatalf("secret %q was accepted", secret)
			}
		}
	})
}

// E-hpar-21 (decided: Go takes bytes through a new function)
func TestCaseE_hpar21_FixedProviderPayloadTakesBytes(t *testing.T) {
	t.Run("E-hpar-21", func(t *testing.T) {
		if got := FormatProviderPayloadBytes("anthropic", vectorPrompt, []byte(vectorResponse)); got != vectorPayload {
			t.Fatalf("UTF-8 bytes of the shared vector response gave %s", got)
		}
		got := FormatProviderPayloadBytes("openai", "p", []byte{0xff, 0xfe})
		if got != `{"prompt":"p","provider":"openai","response":"base64://4="}` {
			t.Fatalf("non-UTF-8 bytes gave %s", got)
		}
		if sha256Of(got) != "7cee95840090079b374e998b0b1ab1b1b38bc5c26322559eafbc1b38ad032015" {
			t.Fatal("the bytes vector hash differs from the shared one")
		}
		if FormatProviderPayload("openai", "p", "r") != `{"prompt":"p","provider":"openai","response":"r"}` {
			t.Fatal("FormatProviderPayload changed")
		}
	})
}

// E-pre-06
// E-hpar-03
// (decided: error-returning Checked variants beside the old builders)
func TestCaseE_pre06_FixedCheckedPreimagesRefuseAZeroByte(t *testing.T) {
	hex64 := strings.Repeat("a", 64)
	target := SignOffTarget{Kind: SignOffTargetRecord, RunID: 3, Digest: hex64}
	for _, id := range []string{"E-pre-06", "E-hpar-03"} {
		t.Run(id, func(t *testing.T) {
			var validation *ValidationError
			if _, err := OwnerChangePreimageChecked("account-1", "run.deleted", "1:a\x00b", "t", "n"); !errors.As(err, &validation) {
				t.Fatalf("OwnerChangePreimageChecked: err %v, want a *ValidationError", err)
			}
			if _, err := OwnerChangePreimageChecked("account-1", "run.deleted", "1:a", "t", "n\xff"); !errors.As(err, &validation) {
				t.Fatalf("OwnerChangePreimageChecked took invalid UTF-8: %v", err)
			}
			good, err := OwnerChangePreimageChecked("account-1", "run.deleted", "1:a", "t", "n")
			if err != nil || !bytes.Equal(good, OwnerChangePreimage("account-1", "run.deleted", "1:a", "t", "n")) {
				t.Fatalf("OwnerChangePreimageChecked: %v", err)
			}
			if _, err := SignOffPreimageChecked("account-1\x00", strings.Repeat("0", 64), target, SignOffApprove, "", "t", "n"); !errors.As(err, &validation) {
				t.Fatalf("SignOffPreimageChecked: err %v, want a *ValidationError", err)
			}
			if _, err := SignalEventHashChecked("run.sealed\x00x", hex64, "account-1", 1, strings.Repeat("0", 64)); !errors.As(err, &validation) {
				t.Fatalf("SignalEventHashChecked: err %v, want a *ValidationError", err)
			}
			// The old builders are unchanged.
			if string(OwnerChangePreimage("a\x00", "b", "c", "d", "e")) != ownerChangeForm+"\x00a\x00\x00b\x00c\x00d\x00e" {
				t.Fatal("OwnerChangePreimage changed")
			}
		})
	}
}

// E-hpar-04 (decided: SignOffPreimageChecked refuses what R, Python and Node refuse)
func TestCaseE_hpar04_FixedSignOffPreimageCheckedFieldChecks(t *testing.T) {
	t.Run("E-hpar-04", func(t *testing.T) {
		hex64 := strings.Repeat("a", 64)
		zero := strings.Repeat("0", 64)
		record := SignOffTarget{Kind: SignOffTargetRecord, RunID: 3, Digest: hex64}
		job := SignOffTarget{Kind: SignOffTargetJob, RunID: 3, Digest: hex64, JobID: "job-1"}
		for _, tc := range []struct {
			name             string
			previous         string
			target           SignOffTarget
			decision, noteID string
		}{
			{"previous hash not hex", "xyz", record, SignOffApprove, ""},
			{"previous hash upper case", strings.Repeat("A", 64), record, SignOffApprove, ""},
			{"decision maybe", zero, record, "maybe", ""},
			{"run 0", zero, SignOffTarget{Kind: SignOffTargetRecord, Digest: hex64}, SignOffApprove, ""},
			{"unknown kind", zero, SignOffTarget{Kind: "thing", RunID: 3, Digest: hex64}, SignOffApprove, ""},
			{"digest not hex", zero, SignOffTarget{Kind: SignOffTargetRecord, RunID: 3, Digest: "d"}, SignOffApprove, ""},
			{"job with no job_id", zero, SignOffTarget{Kind: SignOffTargetJob, RunID: 3, Digest: hex64}, SignOffApprove, ""},
			{"job_id on a record", zero, SignOffTarget{Kind: SignOffTargetRecord, RunID: 3, Digest: hex64, JobID: "job-1"}, SignOffApprove, ""},
			{"job_id not a job name", zero, SignOffTarget{Kind: SignOffTargetJob, RunID: 3, Digest: hex64, JobID: "job 1"}, SignOffApprove, ""},
			{"note hash not hex", zero, record, SignOffApprove, "note"},
		} {
			var validation *ValidationError
			if _, err := SignOffPreimageChecked("account-1", tc.previous, tc.target, tc.decision, tc.noteID, "t", "n"); !errors.As(err, &validation) {
				t.Fatalf("%s: err %v, want a *ValidationError", tc.name, err)
			}
		}
		for _, target := range []SignOffTarget{record, job} {
			for _, note := range []string{"", hex64} {
				got, err := SignOffPreimageChecked("account-1", zero, target, SignOffReject, note, "t", "n")
				if err != nil || !bytes.Equal(got, SignOffPreimage("account-1", zero, target, SignOffReject, note, "t", "n")) {
					t.Fatalf("a good sign-off: %v", err)
				}
			}
		}
	})
}

// E-hpar-05 (decided: SignalEventHashChecked refuses what R, Python and Node refuse)
func TestCaseE_hpar05_FixedSignalEventHashCheckedFieldChecks(t *testing.T) {
	t.Run("E-hpar-05", func(t *testing.T) {
		hex64 := strings.Repeat("e", 64)
		zero := strings.Repeat("0", 64)
		for _, tc := range []struct {
			name, entry, account, previous string
			sequence                       int64
		}{
			{"sequence 0", hex64, "account-1", zero, 0},
			{"sequence -1", hex64, "account-1", zero, -1},
			{"entry hash not hex", "e", "account-1", zero, 1},
			{"previous hash not hex", hex64, "account-1", "0", 1},
			{"account not an account", hex64, "acct-1", zero, 1},
			{"account 0", hex64, "account-0", zero, 1},
		} {
			var validation *ValidationError
			if _, err := SignalEventHashChecked("run.sealed", tc.entry, tc.account, tc.sequence, tc.previous); !errors.As(err, &validation) {
				t.Fatalf("%s: err %v, want a *ValidationError", tc.name, err)
			}
		}
		got, err := SignalEventHashChecked("a.kind.this.sdk.does.not.know", hex64, "account-7", 3, zero)
		if err != nil || got != SignalEventHash("a.kind.this.sdk.does.not.know", hex64, "account-7", 3, zero) {
			t.Fatalf("a good event: %v", err)
		}
	})
}

// E-mcp-par-15 (decided: a runs page with no total gives no total)
func TestCaseE_mcpPar15_FixedRunsPageWithNoTotalGivesNil(t *testing.T) {
	t.Run("E-mcp-par-15", func(t *testing.T) {
		var answer atomic.Pointer[string]
		setAnswer := func(body string) { answer.Store(&body) }
		setAnswer(`{"ok":true,"runs":[{"id":4}]}`)
		srv, _ := esdkSpServer(t, func(i int, w http.ResponseWriter, r *http.Request) { esdkSpJSON(w, 200, *answer.Load()) })
		c := esdkSpClient(t, Config{BaseURL: srv.URL, APIKey: "k"})
		ctx := context.Background()
		pages := map[string]func() (*RunsPage, error){
			"ListRunsPage":        func() (*RunsPage, error) { return c.ListRunsPage(ctx, nil) },
			"SearchRunsPage":      func() (*RunsPage, error) { return c.SearchRunsPage(ctx, nil) },
			"ListAccountRunsPage": func() (*RunsPage, error) { return c.ListAccountRunsPage(ctx, nil) },
		}
		olds := map[string]func() ([]RunSummary, int64, error){
			"ListRuns":        func() ([]RunSummary, int64, error) { return c.ListRuns(ctx, nil) },
			"SearchRuns":      func() ([]RunSummary, int64, error) { return c.SearchRuns(ctx, nil) },
			"ListAccountRuns": func() ([]RunSummary, int64, error) { return c.ListAccountRuns(ctx, nil) },
		}
		for name, call := range pages {
			page, err := call()
			if err != nil || page.Total != nil || len(page.Runs) != 1 || page.Runs[0].ID != 4 {
				t.Fatalf("%s with no total: page %+v err %v, want a nil Total", name, page, err)
			}
		}
		for name, call := range olds {
			runs, total, err := call()
			if err != nil || total != 0 || len(runs) != 1 {
				t.Fatalf("%s with no total: total %d err %v, want 0 as before", name, total, err)
			}
		}
		// A real answer always carries total, and reads as before.
		setAnswer(`{"ok":true,"runs":[{"id":4}],"total":12}`)
		for name, call := range pages {
			page, err := call()
			if err != nil || page.Total == nil || *page.Total != 12 {
				t.Fatalf("%s with total 12: page %+v err %v", name, page, err)
			}
		}
		for name, call := range olds {
			if _, total, err := call(); err != nil || total != 12 {
				t.Fatalf("%s with total 12: total %d err %v", name, total, err)
			}
		}
		setAnswer(`{"ok":true,"runs":[],"total":0}`)
		if page, err := c.ListRunsPage(ctx, nil); err != nil || page.Total == nil || *page.Total != 0 {
			t.Fatalf("total 0 read as %+v %v, want 0", page, err)
		}
	})
}

// A failed run at a decision stage (E-job-fail-01). Shapes copied from
// verdifax-orchestrator internal/api: the generic stage failure (server.go,
// executeResponse with no receipt) and the five sealed receipts that fill a
// job step (handlePEPGDeny, handleCCVHalt, handleMACCHalt, handleAivpT4Halt,
// attestation_gap.go).

var jfFailed = strings.Repeat("f", 64)

func jfReceipt(clock, hash string) map[string]any {
	return map[string]any{"envelope_id": "env-1", "evaluator_version": "v1", clock: "2026-12-08T00:00:00Z", "anchor_required": true, "hash": hash}
}

func jfFailureBody() map[string]any {
	return map[string]any{"ok": false, "run_id": 7, "duration_ms": 12,
		"error": "stage AIVP_T4: review call failed: upstream timeout", "error_stage": "AIVP_T4", "record_hash": jfFailed}
}

func jfSealedBody(kind, hash string) map[string]any {
	body := map[string]any{"ok": false, "run_id": 7, "duration_ms": 12, "record_hash": hash}
	partial := map[string]any{"ManifestHash": strings.Repeat("9", 64)}
	switch kind {
	case "deny_receipt":
		body["error"], body["error_stage"], body["partial_manifest"] = "PEPG denied: R1", "PEPG", partial
		body[kind] = jfReceipt("deny_clock", hash)
	case "ccv_halt_receipt":
		body["error"], body["error_stage"], body["partial_manifest"] = "ccv halted", "CCV", partial
		body[kind] = jfReceipt("halt_clock", hash)
	case "macc_halt_receipt":
		body["error"], body["error_stage"], body["partial_manifest"] = "macc halted", "MACC", partial
		body[kind] = jfReceipt("halt_clock", hash)
	case "aivp_t4_halt_receipt":
		body["error"], body["error_stage"], body["partial_manifest"] = "aivp-t4 halted", "AIVP_T4", partial
		body[kind] = jfReceipt("halt_clock", hash)
		body["aivp_trace_text"] = "the reviewed text"
	case "attestation_gap_receipt":
		body["error"], body["error_stage"] = "ATTESTATION_GAP", "PEPG_ADMISSION"
		body[kind] = jfReceipt("gap_clock", hash)
	}
	return body
}

// jfServer answers request n (from 1) with answers[n-1]: a 422 body, or
// nil for a success sealing strings.Repeat(digit, 64) for the nth success.
func jfServer(t *testing.T, answers []map[string]any) (*httptest.Server, func() [][]any) {
	t.Helper()
	var mu sync.Mutex
	var previous [][]any
	successes := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		var sent struct {
			Job struct {
				Previous []any `json:"previous_record_hashes"`
			} `json:"job"`
		}
		_ = json.Unmarshal(raw, &sent)
		mu.Lock()
		previous = append(previous, sent.Job.Previous)
		answer := answers[len(previous)-1]
		if answer == nil {
			successes++
		}
		n := successes
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		if answer != nil {
			w.WriteHeader(http.StatusUnprocessableEntity)
			_ = json.NewEncoder(w).Encode(answer)
			return
		}
		hash := strings.Repeat(strconv.Itoa(n), 64)
		fmt.Fprintf(w, `{"ok":true,"run_id":%d,"duration_ms":12,"record_hash":%q,"manifest":{"ManifestHash":%q}}`, n, hash, hash)
	}))
	return srv, func() [][]any {
		mu.Lock()
		defer mu.Unlock()
		return append([][]any(nil), previous...)
	}
}

func jfRequest() *AttestRequest {
	return &AttestRequest{PayloadText: "s", ProgramID: strings.Repeat("a", 64), RouteID: "r", RegistryRecordHash: strings.Repeat("b", 64)}
}

// E-job-fail-01
func TestCaseE_JobFail01_FixedFailedRunAtADecisionStageIsNotAStep(t *testing.T) {
	srv, previous := jfServer(t, []map[string]any{nil, jfFailureBody(), nil, nil})
	defer srv.Close()
	c, err := NewClient(Config{BaseURL: srv.URL, APIKey: "k", MaxRetries: -1})
	if err != nil {
		t.Fatal(err)
	}
	j, err := c.Job("j")
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	one, two, three := strings.Repeat("1", 64), strings.Repeat("2", 64), strings.Repeat("3", 64)
	if _, err := j.Step(ctx, "read", jfRequest()); err != nil {
		t.Fatal(err)
	}
	_, scoreErr := j.Step(ctx, "score", jfRequest())
	var apiErr *APIError
	if !errors.As(scoreErr, &apiErr) || apiErr.Status != http.StatusUnprocessableEntity || string(apiErr.RecordHash) != jfFailed {
		t.Fatalf("E-job-fail-01: score err=%v, want a 422 *APIError with the failure receipt's hash", scoreErr)
	}
	if got := j.RecordHashes(); len(got) != 1 || got["read"] != one {
		t.Fatalf("E-job-fail-01: the failed step is in the map: %v", got)
	}
	if kind := apiErr.SealedReceipt(); kind != "" {
		t.Fatalf("E-job-fail-01: SealedReceipt()=%q on a failure, want \"\"", kind)
	}
	// The step stays free: the same step id is sent again and follows read.
	if _, err := j.Step(ctx, "score", jfRequest()); err != nil {
		t.Fatal(err)
	}
	if _, err := j.Step(ctx, "decide", jfRequest()); err != nil {
		t.Fatal(err)
	}
	sent := previous()
	if len(sent[2]) != 1 || sent[2][0] != one {
		t.Fatalf("E-job-fail-01: resent score previous_record_hashes=%v, want [read]", sent[2])
	}
	if len(sent[3]) != 1 || sent[3][0] != two || sent[3][0] == jfFailed {
		t.Fatalf("E-job-fail-01: decide previous_record_hashes=%v, want [score]", sent[3])
	}
	if got := j.RecordHashes(); got["score"] != two || got["decide"] != three {
		t.Fatalf("E-job-fail-01: map=%v", got)
	}
	t.Logf("E-job-fail-01: map=%v; decide previous_record_hashes=%v", j.RecordHashes(), sent[3])
}

// E-job-fail-01: every sealed receipt kind fills the step, AIVP_T4 halt included.
func TestCaseE_JobFail01_FixedSealedReceiptIsRecorded(t *testing.T) {
	for _, kind := range []string{"aivp_t4_halt_receipt", "deny_receipt", "ccv_halt_receipt", "macc_halt_receipt", "attestation_gap_receipt"} {
		t.Run(kind, func(t *testing.T) {
			sealed := strings.Repeat("d", 64)
			srv, previous := jfServer(t, []map[string]any{nil, jfSealedBody(kind, sealed), nil})
			defer srv.Close()
			c, err := NewClient(Config{BaseURL: srv.URL, APIKey: "k", MaxRetries: -1})
			if err != nil {
				t.Fatal(err)
			}
			j, err := c.Job("j")
			if err != nil {
				t.Fatal(err)
			}
			ctx := context.Background()
			if _, err := j.Step(ctx, "read", jfRequest()); err != nil {
				t.Fatal(err)
			}
			_, scoreErr := j.Step(ctx, "score", jfRequest())
			var apiErr *APIError
			if !errors.As(scoreErr, &apiErr) {
				t.Fatalf("E-job-fail-01: %s err=%v, want *APIError", kind, scoreErr)
			}
			if got := j.RecordHashes()["score"]; got != sealed {
				t.Fatalf("E-job-fail-01: %s not recorded: %v", kind, j.RecordHashes())
			}
			if got := apiErr.SealedReceipt(); got != kind {
				t.Fatalf("E-job-fail-01: SealedReceipt()=%q, want %q", got, kind)
			}
			if _, err := j.Step(ctx, "decide", jfRequest()); err != nil {
				t.Fatal(err)
			}
			if sent := previous(); len(sent[2]) != 1 || sent[2][0] != sealed {
				t.Fatalf("E-job-fail-01: %s next previous_record_hashes=%v, want [%s]", kind, sent[2], sealed)
			}
		})
	}
}

// E-job-fail-01: a deny whose store write failed. The receipt is sent, but no
// run was stored, so run_id is 0 (handlePEPGDeny leaves it out, as
// omitempty; the halt handlers send 0). It is not a step.
func TestCaseE_JobFail01_FixedUnstoredReceiptIsNotAStep(t *testing.T) {
	for _, name := range []string{"run_id 0", "no run_id"} {
		t.Run(name, func(t *testing.T) {
			unstored := jfSealedBody("deny_receipt", strings.Repeat("d", 64))
			if name == "run_id 0" {
				unstored["run_id"] = 0
			} else {
				delete(unstored, "run_id")
			}
			srv, previous := jfServer(t, []map[string]any{nil, unstored, nil})
			defer srv.Close()
			c, err := NewClient(Config{BaseURL: srv.URL, APIKey: "k", MaxRetries: -1})
			if err != nil {
				t.Fatal(err)
			}
			j, err := c.Job("j")
			if err != nil {
				t.Fatal(err)
			}
			ctx := context.Background()
			one, two := strings.Repeat("1", 64), strings.Repeat("2", 64)
			if _, err := j.Step(ctx, "read", jfRequest()); err != nil {
				t.Fatal(err)
			}
			_, scoreErr := j.Step(ctx, "score", jfRequest())
			var apiErr *APIError
			if !errors.As(scoreErr, &apiErr) {
				t.Fatalf("E-job-fail-01: %s err=%v, want *APIError", name, scoreErr)
			}
			if got := j.RecordHashes(); len(got) != 1 || got["read"] != one {
				t.Fatalf("E-job-fail-01: %s: the unstored receipt is in the map: %v", name, got)
			}
			if got := apiErr.SealedReceipt(); got != "deny_receipt" {
				t.Fatalf("E-job-fail-01: SealedReceipt()=%q, want deny_receipt", got)
			}
			// The step stays free: the same step id is sent again and follows read.
			if _, err := j.Step(ctx, "score", jfRequest()); err != nil {
				t.Fatal(err)
			}
			if sent := previous(); len(sent[2]) != 1 || sent[2][0] != one {
				t.Fatalf("E-job-fail-01: %s: resent score previous_record_hashes=%v, want [read]", name, sent[2])
			}
			if got := j.RecordHashes()["score"]; got != two {
				t.Fatalf("E-job-fail-01: %s: map=%v", name, j.RecordHashes())
			}
		})
	}
}
