package verdifax

// Case list group e_sdk, part m1: SDK methods for execute, batch,
// verify-determinism, the job helper, and runs and records. Each test is
// named after its case ID and checks the "Right answer" column of
// business-records/case-list/E-sdks-connector-cli.md. The stand-in
// servers listen on 127.0.0.1 only.

import (
	"bytes"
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

const (
	esdkM1P  = "a" + "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	esdkM1R  = "b" + "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	esdkM1OK = `{"ok":true,"run_id":1,"record_hash":"1111111111111111111111111111111111111111111111111111111111111111","manifest":{"ManifestHash":"9999999999999999999999999999999999999999999999999999999999999999"}}`
)

type esdkM1Seen struct {
	Method string
	URL    string
	Body   []byte
}

type esdkM1Server struct {
	mu   sync.Mutex
	seen []esdkM1Seen
	srv  *httptest.Server
}

func (s *esdkM1Server) requests() []esdkM1Seen {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]esdkM1Seen(nil), s.seen...)
}

func (s *esdkM1Server) body(t *testing.T, i int) map[string]any {
	t.Helper()
	var out map[string]any
	if err := json.Unmarshal(s.requests()[i].Body, &out); err != nil {
		t.Fatalf("request %d body: %v", i, err)
	}
	return out
}

// esdkM1Serve answers every request with answer(n, w, r), where n counts
// requests from 1.
func esdkM1Serve(t *testing.T, answer func(n int, w http.ResponseWriter, r *http.Request)) *esdkM1Server {
	t.Helper()
	s := &esdkM1Server{}
	s.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		s.mu.Lock()
		s.seen = append(s.seen, esdkM1Seen{Method: r.Method, URL: r.URL.RequestURI(), Body: raw})
		n := len(s.seen)
		s.mu.Unlock()
		answer(n, w, r)
	}))
	t.Cleanup(s.srv.Close)
	return s
}

func esdkM1Answer(status int, body string, headers ...string) func(int, http.ResponseWriter, *http.Request) {
	return func(_ int, w http.ResponseWriter, _ *http.Request) {
		for i := 0; i+1 < len(headers); i += 2 {
			w.Header().Set(headers[i], headers[i+1])
		}
		if w.Header().Get("Content-Type") == "" {
			w.Header().Set("Content-Type", "application/json")
		}
		w.WriteHeader(status)
		_, _ = io.WriteString(w, body)
	}
}

func esdkM1Client(t *testing.T, s *esdkM1Server, cfg Config) *Client {
	t.Helper()
	cfg.BaseURL = s.srv.URL
	cfg.APIKey = "k"
	if cfg.RetryBaseDelay == 0 {
		cfg.RetryBaseDelay = time.Millisecond
	}
	c, err := NewClient(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func esdkM1Row() ExecuteRequest {
	return ExecuteRequest{PayloadText: "p", ProgramID: esdkM1P, RouteID: "r", RegistryRecordHash: esdkM1R}
}

func esdkM1Attest() *AttestRequest {
	return &AttestRequest{PayloadText: "p", ProgramID: esdkM1P, RouteID: "r", RegistryRecordHash: esdkM1R}
}

// E-exec-04
func TestCaseE_Exec04_M1_RouteIDBoundarySentUnchanged(t *testing.T) {
	t.Run("E-exec-04", func(t *testing.T) {
		s := esdkM1Serve(t, esdkM1Answer(200, esdkM1OK))
		c := esdkM1Client(t, s, Config{})
		routes := []string{strings.Repeat("~", 256), "a.b/c d.e/f g"}
		for _, route := range routes {
			req := esdkM1Attest()
			req.RouteID = route
			if _, err := c.Attest(context.Background(), req); err != nil {
				t.Fatalf("E-exec-04: %q refused: %v", route, err)
			}
		}
		long := esdkM1Attest()
		long.RouteID = strings.Repeat("a", 257)
		if _, err := c.Attest(context.Background(), long); err == nil {
			t.Fatal("E-exec-04: a 257-character route_id was accepted")
		}
		for i, route := range routes {
			if got := s.body(t, i)["route_id"]; got != route {
				t.Fatalf("E-exec-04: sent %q, want %q", got, route)
			}
		}
	})
}

// E-exec-10
func TestCaseE_Exec10_M1_EmptyPayloadRefusedBeforeSending(t *testing.T) {
	t.Run("E-exec-10", func(t *testing.T) {
		s := esdkM1Serve(t, esdkM1Answer(200, esdkM1OK))
		c := esdkM1Client(t, s, Config{})
		empty := esdkM1Attest()
		empty.PayloadText = ""
		if _, err := c.Attest(context.Background(), empty); err == nil {
			t.Fatal("E-exec-10: Attest with no payload was accepted")
		}
		empty.Payload = []byte{}
		if _, err := c.Attest(context.Background(), empty); err == nil {
			t.Fatal("E-exec-10: Attest with empty bytes was accepted")
		}
		row := esdkM1Row()
		row.PayloadText = ""
		if _, err := c.Execute(context.Background(), &row); err == nil {
			t.Fatal("E-exec-10: Execute with no payload was accepted")
		}
		if n := len(s.requests()); n != 0 {
			t.Fatalf("E-exec-10: %d requests sent", n)
		}
	})
}

// E-exec-14
func TestCaseE_Exec14_M1_EmptyAIOutputTextLeftOut(t *testing.T) {
	t.Run("E-exec-14", func(t *testing.T) {
		s := esdkM1Serve(t, esdkM1Answer(200, esdkM1OK))
		c := esdkM1Client(t, s, Config{})
		row := esdkM1Row()
		row.AIOutputText = ""
		if _, err := c.Execute(context.Background(), &row); err != nil {
			t.Fatal(err)
		}
		if _, present := s.body(t, 0)["ai_output_text"]; present {
			t.Fatalf("E-exec-14: body %s holds ai_output_text", s.requests()[0].Body)
		}
	})
}

// E-exec-17
func TestCaseE_Exec17_M1_EmptyAttestedContextIsAttestedFalse(t *testing.T) {
	t.Run("E-exec-17", func(t *testing.T) {
		s := esdkM1Serve(t, esdkM1Answer(200, esdkM1OK))
		c := esdkM1Client(t, s, Config{})
		for _, ctxBlock := range []map[string]any{{}, {"actor_id": "", "model_name": ""}} {
			req := esdkM1Attest()
			req.AttestedContext = ctxBlock
			if _, err := c.Attest(context.Background(), req); err != nil {
				t.Fatal(err)
			}
		}
		for i := range s.requests() {
			block, _ := s.body(t, i)["attested_context"].(map[string]any)
			if block == nil || block["attested"] != false {
				t.Fatalf("E-exec-17: request %d sent %s", i, s.requests()[i].Body)
			}
		}
	})
}

// E-exec-29
func TestCaseE_Exec29_M1_JobHashListsNotCheckedOnClient(t *testing.T) {
	t.Run("E-exec-29", func(t *testing.T) {
		s := esdkM1Serve(t, esdkM1Answer(200, esdkM1OK))
		c := esdkM1Client(t, s, Config{})
		var previous, external []string
		for i := range 65 {
			previous = append(previous, fmt.Sprintf("%064x", i))
		}
		for i := range 17 {
			external = append(external, fmt.Sprintf("%064x", i))
		}
		external = append(external, "not-hex")
		req := esdkM1Attest()
		req.Job = &JobLink{JobID: "j", StepID: "s", PreviousRecordHashes: previous, ExternalPrevious: external}
		if _, err := c.Attest(context.Background(), req); err != nil {
			t.Fatalf("E-exec-29: refused on the client: %v", err)
		}
		job := s.body(t, 0)["job"].(map[string]any)
		if len(job["previous_record_hashes"].([]any)) != 65 || len(job["external_previous"].([]any)) != 18 {
			t.Fatalf("E-exec-29: sent %v", job)
		}
	})
}

// E-exec-35
func TestCaseE_Exec35_M1_GoLeavesOutFalseMFAAndZeroSessionAge(t *testing.T) {
	t.Run("E-exec-35", func(t *testing.T) {
		s := esdkM1Serve(t, esdkM1Answer(200, esdkM1OK))
		c := esdkM1Client(t, s, Config{})
		req := esdkM1Attest()
		req.AttestedContext = map[string]any{"actor_id": "u1"}
		req.PolicyContext = &PolicyContext{ActorType: "user", MFASatisfied: false, SessionAgeSeconds: 0}
		if _, err := c.Attest(context.Background(), req); err != nil {
			t.Fatal(err)
		}
		policy := s.body(t, 0)["policy_context"].(map[string]any)
		if _, present := policy["mfa_satisfied"]; present {
			t.Fatalf("E-exec-35: sent %v", policy)
		}
		if _, present := policy["session_age_seconds"]; present {
			t.Fatalf("E-exec-35: sent %v", policy)
		}
	})
}

// E-exec-38
func TestCaseE_Exec38_M1_PolicyHash409IsAPIErrorWithSignedText(t *testing.T) {
	t.Run("E-exec-38", func(t *testing.T) {
		s := esdkM1Serve(t, esdkM1Answer(409, `{"ok":false,"error":"another policy is active"}`))
		c := esdkM1Client(t, s, Config{SigningKey: vectorSeed(), MaxRetries: 3})
		req := esdkM1Attest()
		req.ExpectedPolicyHash = strings.Repeat("c", 64)
		_, err := c.Attest(context.Background(), req)
		var api *APIError
		if !errors.As(err, &api) || api.Status != 409 {
			t.Fatalf("E-exec-38: err=%v", err)
		}
		if api.SignedRequest == "" || api.SignedRequest != s.body(t, 0)["signed_request"] {
			t.Fatalf("E-exec-38: signed text %q", api.SignedRequest)
		}
		if n := len(s.requests()); n != 1 {
			t.Fatalf("E-exec-38: %d requests", n)
		}
	})
}

// E-exec-40
func TestCaseE_Exec40_M1_UnsignedExecuteForwardsCallerSignature(t *testing.T) {
	t.Run("E-exec-40", func(t *testing.T) {
		s := esdkM1Serve(t, esdkM1Answer(200, esdkM1OK))
		c := esdkM1Client(t, s, Config{})
		row := esdkM1Row()
		row.RequestSignature = &RequestSignature{Signature: "c2ln", SignedAt: "2026-12-01T00:00:00Z", Nonce: "n"}
		if _, err := c.Execute(context.Background(), &row); err != nil {
			t.Fatal(err)
		}
		sig := s.body(t, 0)["request_signature"].(map[string]any)
		if sig["signature"] != "c2ln" || sig["nonce"] != "n" || sig["signed_at"] != "2026-12-01T00:00:00Z" {
			t.Fatalf("E-exec-40: sent %v", sig)
		}
	})
}

// E-exec-44
func TestCaseE_Exec44_M1_NoManifestReturnedAsGot(t *testing.T) {
	t.Run("E-exec-44", func(t *testing.T) {
		s := esdkM1Serve(t, esdkM1Answer(200, `{"ok":true,"run_id":3}`))
		c := esdkM1Client(t, s, Config{})
		row := esdkM1Row()
		out, err := c.Execute(context.Background(), &row)
		if err != nil || out.RunID != 3 || out.Manifest.ManifestHash != "" {
			t.Fatalf("E-exec-44: out=%+v err=%v", out, err)
		}
	})
}

// E-exec-45
func TestCaseE_Exec45_M1_SignedExecuteDroppedNotRetriedNoSignedText(t *testing.T) {
	t.Run("E-exec-45", func(t *testing.T) {
		s := esdkM1Serve(t, func(_ int, w http.ResponseWriter, _ *http.Request) {
			conn, _, err := w.(http.Hijacker).Hijack()
			if err == nil {
				_ = conn.Close()
			}
		})
		c := esdkM1Client(t, s, Config{SigningKey: vectorSeed(), MaxRetries: 3})
		row := esdkM1Row()
		_, err := c.Execute(context.Background(), &row)
		if err == nil {
			t.Fatal("E-exec-45: no error")
		}
		var api *APIError
		if errors.As(err, &api) {
			t.Fatalf("E-exec-45: a transport error came back as *APIError %+v", api)
		}
		if strings.Contains(err.Error(), "signed_request") {
			t.Fatalf("E-exec-45: error %v carries signed text", err)
		}
		if n := len(s.requests()); n != 1 {
			t.Fatalf("E-exec-45: %d requests", n)
		}
	})
}

// E-exec-50
func TestCaseE_Exec50_M1_ProviderHelperEmptyResponseRefused(t *testing.T) {
	t.Run("E-exec-50", func(t *testing.T) {
		s := esdkM1Serve(t, esdkM1Answer(200, esdkM1OK))
		c := esdkM1Client(t, s, Config{})
		if _, err := c.AttestClaudeResponse(context.Background(), esdkM1P, "r", esdkM1R, "p", ""); err == nil {
			t.Fatal("E-exec-50: Claude helper accepted an empty response")
		}
		if _, err := c.AttestOpenAIResponse(context.Background(), esdkM1P, "r", esdkM1R, "p", ""); err == nil {
			t.Fatal("E-exec-50: OpenAI helper accepted an empty response")
		}
		if n := len(s.requests()); n != 0 {
			t.Fatalf("E-exec-50: %d requests", n)
		}
	})
}

// E-exec-51
func TestCaseE_Exec51_M1_ProviderHelperInvalidUTF8Refused(t *testing.T) {
	t.Run("E-exec-51", func(t *testing.T) {
		s := esdkM1Serve(t, esdkM1Answer(200, esdkM1OK))
		c := esdkM1Client(t, s, Config{})
		if _, err := c.AttestClaudeResponse(context.Background(), esdkM1P, "r", esdkM1R, "p", "a\xffb"); err == nil {
			t.Fatal("E-exec-51: invalid UTF-8 response accepted")
		}
		if _, err := c.AttestOpenAIResponse(context.Background(), esdkM1P, "r", esdkM1R, "\xfe", "ok"); err == nil {
			t.Fatal("E-exec-51: invalid UTF-8 prompt accepted")
		}
		if n := len(s.requests()); n != 0 {
			t.Fatalf("E-exec-51: %d requests", n)
		}
	})
}

// E-batch-09
func TestCaseE_Batch09_M1_PolicyRefusedRowHasDenyReceipt(t *testing.T) {
	t.Run("E-batch-09", func(t *testing.T) {
		s := esdkM1Serve(t, esdkM1Answer(200, `{"ok":true,"total":2,"successful":1,"failed":1,"results":[`+
			`{"index":0,"ok":true,"run_id":1,"manifest":{"ManifestHash":"`+esdkM1P+`"}},`+
			`{"index":1,"ok":false,"run_id":2,"error":"policy denied","error_stage":"PEPG","deny_receipt":{"fired_rule_id":"r1"}}]}`))
		c := esdkM1Client(t, s, Config{})
		out, err := c.ExecuteBatch(context.Background(), []ExecuteRequest{esdkM1Row(), esdkM1Row()})
		if err != nil {
			t.Fatal(err)
		}
		if !out.Results[0].OK || out.Results[0].Manifest == nil || out.Results[0].Manifest.ManifestHash != esdkM1P {
			t.Fatalf("E-batch-09: row 0 %+v", out.Results[0])
		}
		if out.Results[1].OK || out.Results[1].DenyReceipt["fired_rule_id"] != "r1" || out.Results[1].ErrorStage != "PEPG" {
			t.Fatalf("E-batch-09: row 1 %+v", out.Results[1])
		}
	})
}

// E-batch-12
func TestCaseE_Batch12_M1_OriginHashInBatchRowSent(t *testing.T) {
	t.Run("E-batch-12", func(t *testing.T) {
		s := esdkM1Serve(t, esdkM1Answer(200, `{"ok":true,"results":[{"index":0,"ok":false,"error":"source_ip_hash is computed by the server"}]}`))
		c := esdkM1Client(t, s, Config{})
		row := esdkM1Row()
		row.RequestSubstance = map[string]any{"origin": map[string]any{"source_ip_hash": strings.Repeat("d", 64)}}
		if _, err := c.ExecuteBatch(context.Background(), []ExecuteRequest{row}); err != nil {
			t.Fatalf("E-batch-12: refused on the client: %v", err)
		}
		if !bytes.Contains(s.requests()[0].Body, []byte(`"source_ip_hash":"`+strings.Repeat("d", 64)+`"`)) {
			t.Fatalf("E-batch-12: sent %s", s.requests()[0].Body)
		}
	})
}

// E-batch-16
func TestCaseE_Batch16_M1_WholeBatchErrorDiscardsSignedTextNotRetried(t *testing.T) {
	t.Run("E-batch-16", func(t *testing.T) {
		for _, status := range []int{500, 503} {
			s := esdkM1Serve(t, esdkM1Answer(status, `{"ok":false,"error":"boom"}`))
			c := esdkM1Client(t, s, Config{SigningKey: vectorSeed(), MaxRetries: 3})
			out, err := c.ExecuteBatch(context.Background(), []ExecuteRequest{esdkM1Row()})
			var api *APIError
			if out != nil || !errors.As(err, &api) || api.Status != status || api.SignedRequest != "" {
				t.Fatalf("E-batch-16: out=%v err=%v", out, err)
			}
			if n := len(s.requests()); n != 1 {
				t.Fatalf("E-batch-16: %d requests for %d", n, status)
			}
		}
	})
}

// E-det-02
func TestCaseE_Det02_M1_GoSendsJobToDeterminism(t *testing.T) {
	t.Run("E-det-02", func(t *testing.T) {
		s := esdkM1Serve(t, esdkM1Answer(400, `{"ok":false,"error":"a determinism check cannot be a job step"}`))
		c := esdkM1Client(t, s, Config{})
		row := esdkM1Row()
		row.Job = &JobLink{JobID: "j", StepID: "s"}
		_, err := c.VerifyDeterminism(context.Background(), &row)
		var api *APIError
		if !errors.As(err, &api) || api.Status != 400 {
			t.Fatalf("E-det-02: err=%v", err)
		}
		if job, _ := s.body(t, 0)["job"].(map[string]any); job["job_id"] != "j" {
			t.Fatalf("E-det-02: sent %s", s.requests()[0].Body)
		}
	})
}

const esdkM1RefusedBoth = `{"ok":true,"deterministic":true,` +
	`"first":{"run_id":1,"manifest_hash":"cc","duration_ms":1,"status":"pepg_deny","receipt":{"fired_rule_id":"r1","n":9007199254740993}},` +
	`"second":{"run_id":2,"manifest_hash":"cc","duration_ms":1,"status":"pepg_deny","receipt":{"fired_rule_id":"r1","n":9007199254740993}},` +
	`"diff":{"differs":false,"manifest_hash_differs":false,"bundle_hash_differs":false}}`

// E-det-03
func TestCaseE_Det03_M1_RefusedBothSidesDeterministicReceiptsKept(t *testing.T) {
	t.Run("E-det-03", func(t *testing.T) {
		s := esdkM1Serve(t, esdkM1Answer(200, esdkM1RefusedBoth))
		c := esdkM1Client(t, s, Config{})
		row := esdkM1Row()
		out, err := c.VerifyDeterminism(context.Background(), &row)
		if err != nil || !out.Deterministic || out.First.Status != "pepg_deny" {
			t.Fatalf("E-det-03: out=%+v err=%v", out, err)
		}
		want := `{"fired_rule_id":"r1","n":9007199254740993}`
		if string(out.First.Receipt) != want || string(out.Second.Receipt) != want {
			t.Fatalf("E-det-03: receipts %s / %s", out.First.Receipt, out.Second.Receipt)
		}
	})
}

// E-det-04
func TestCaseE_Det04_M1_RefusedDeterminismCarriesSignedText(t *testing.T) {
	t.Run("E-det-04", func(t *testing.T) {
		for _, tc := range []struct {
			status int
			body   string
		}{
			{409, `{"ok":false,"error":"refused","record_hash":""}`},
			{422, `{"ok":false,"error":"refused","error_stage":"PEPG","record_hash":""}`},
		} {
			s := esdkM1Serve(t, esdkM1Answer(tc.status, tc.body))
			c := esdkM1Client(t, s, Config{SigningKey: vectorSeed(), MaxRetries: 3})
			row := esdkM1Row()
			_, err := c.VerifyDeterminism(context.Background(), &row)
			var api *APIError
			if !errors.As(err, &api) || api.Status != tc.status {
				t.Fatalf("E-det-04: err=%v", err)
			}
			if api.SignedRequest == "" || api.SignedRequest != s.body(t, 0)["signed_request"] || api.RecordHash != "" {
				t.Fatalf("E-det-04: %+v", api)
			}
			if n := len(s.requests()); n != 1 {
				t.Fatalf("E-det-04: %d requests", n)
			}
		}
	})
}

// E-mjob-12
func TestCaseE_Mjob12_M1_SameStepTwiceOverwrites(t *testing.T) {
	t.Run("E-mjob-12", func(t *testing.T) {
		s := esdkM1Serve(t, func(n int, w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = fmt.Fprintf(w, `{"ok":true,"run_id":%d,"record_hash":"%s"}`, n, strings.Repeat(fmt.Sprint(n), 64))
		})
		c := esdkM1Client(t, s, Config{})
		job, err := c.Job("j")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := job.Step(context.Background(), "s", esdkM1Attest()); err != nil {
			t.Fatal(err)
		}
		if _, err := job.Step(context.Background(), "s", esdkM1Attest(), WithAfter()); err != nil {
			t.Fatal(err)
		}
		hashes := job.RecordHashes()
		if len(hashes) != 1 || hashes["s"] != strings.Repeat("2", 64) {
			t.Fatalf("E-mjob-12: %v", hashes)
		}
	})
}

// E-runs-07
func TestCaseE_Runs07_M1_EmptyAllowedToolsHeaderIsEmptyList(t *testing.T) {
	t.Run("E-runs-07", func(t *testing.T) {
		s := esdkM1Serve(t, func(_ int, w http.ResponseWriter, _ *http.Request) {
			w.Header()["X-Verdifax-Allowed-Tools"] = []string{""}
			_, _ = io.WriteString(w, `{}`)
		})
		c := esdkM1Client(t, s, Config{})
		tools, err := c.GetAllowedTools(context.Background())
		if err != nil || tools == nil || len(tools) != 0 {
			t.Fatalf("E-runs-07: tools=%#v err=%v", tools, err)
		}
	})
}

// E-runs-08
func TestCaseE_Runs08_M1_AllowedTools401And403AreErrors(t *testing.T) {
	t.Run("E-runs-08", func(t *testing.T) {
		for _, status := range []int{401, 403} {
			s := esdkM1Serve(t, esdkM1Answer(status, `{"error":"no"}`, "X-Verdifax-Allowed-Tools", "verify_record"))
			c := esdkM1Client(t, s, Config{})
			tools, err := c.GetAllowedTools(context.Background())
			if err == nil || tools != nil {
				t.Fatalf("E-runs-08: %d gave tools=%v err=%v", status, tools, err)
			}
		}
	})
}

// E-runs-11
func TestCaseE_Runs11_M1_ListRunsDropsZeroAndNegativeLimit(t *testing.T) {
	t.Run("E-runs-11", func(t *testing.T) {
		s := esdkM1Serve(t, esdkM1Answer(200, `{"runs":[],"total":0}`))
		c := esdkM1Client(t, s, Config{})
		for _, limit := range []int{0, -1, 501} {
			if _, _, err := c.ListRuns(context.Background(), &ListRunsParams{Limit: limit}); err != nil {
				t.Fatal(err)
			}
		}
		got := []string{}
		for _, r := range s.requests() {
			got = append(got, r.URL)
		}
		if strings.Join(got, " ") != "/runs /runs /runs?limit=501" {
			t.Fatalf("E-runs-11: %v", got)
		}
	})
}

// E-runs-13
func TestCaseE_Runs13_M1_ListRunsEmptyIsNilSlice(t *testing.T) {
	t.Run("E-runs-13", func(t *testing.T) {
		s := esdkM1Serve(t, esdkM1Answer(200, `{"ok":true}`))
		c := esdkM1Client(t, s, Config{})
		runs, total, err := c.ListRuns(context.Background(), nil)
		if err != nil || runs != nil || total != 0 {
			t.Fatalf("E-runs-13: runs=%#v total=%d err=%v", runs, total, err)
		}
	})
}

// E-runs-15
func TestCaseE_Runs15_M1_SearchRunsNoFiltersNoQuery(t *testing.T) {
	t.Run("E-runs-15", func(t *testing.T) {
		s := esdkM1Serve(t, esdkM1Answer(200, `{"runs":[]}`))
		c := esdkM1Client(t, s, Config{})
		if _, _, err := c.SearchRuns(context.Background(), &SearchRunsParams{}); err != nil {
			t.Fatal(err)
		}
		if u := s.requests()[0].URL; u != "/runs/search" {
			t.Fatalf("E-runs-15: %s", u)
		}
	})
}

// E-runs-16
func TestCaseE_Runs16_M1_SearchRunsUnreadable400AndLenient(t *testing.T) {
	t.Run("E-runs-16", func(t *testing.T) {
		s := esdkM1Serve(t, func(_ int, w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			if r.URL.Query().Get("lenient") == "1" {
				_, _ = io.WriteString(w, `{"runs":[]}`)
				return
			}
			w.WriteHeader(400)
			_, _ = io.WriteString(w, `{"error":"bad status"}`)
		})
		c := esdkM1Client(t, s, Config{})
		_, _, err := c.SearchRuns(context.Background(), &SearchRunsParams{Status: "bogus"})
		var api *APIError
		if !errors.As(err, &api) || api.Status != 400 {
			t.Fatalf("E-runs-16: err=%v", err)
		}
		if _, _, err := c.SearchRuns(context.Background(), &SearchRunsParams{Status: "bogus", Lenient: true}); err != nil {
			t.Fatalf("E-runs-16: lenient err=%v", err)
		}
		if !strings.Contains(s.requests()[1].URL, "lenient=1") || strings.Contains(s.requests()[0].URL, "lenient") {
			t.Fatalf("E-runs-16: %v", s.requests())
		}
	})
}

// E-runs-24
func TestCaseE_Runs24_M1_VerifyRun404IsNotFound(t *testing.T) {
	t.Run("E-runs-24", func(t *testing.T) {
		s := esdkM1Serve(t, esdkM1Answer(404, `{"error":"run not found"}`))
		c := esdkM1Client(t, s, Config{})
		_, err := c.VerifyRun(context.Background(), 3)
		var nf *NotFoundError
		if !errors.As(err, &nf) {
			t.Fatalf("E-runs-24: err=%v", err)
		}
	})
}

// E-runs-34 (regression test: case_k_test.go TestCaseE_Runs34_ReceiptIntegersKeptExactly)
func TestCaseE_Runs34_M1_DenyReceiptIntegerAbove2p53Exact(t *testing.T) {
	t.Run("E-runs-34", func(t *testing.T) {
		s := esdkM1Serve(t, esdkM1Answer(200, `{"budget_limit":9007199254740993,"ratio":0.5,"small":42}`))
		c := esdkM1Client(t, s, Config{})
		for _, get := range []func(context.Context, int64) (map[string]any, error){
			c.GetDenyReceipt, c.GetCCVHaltReceipt, c.GetMACCHaltReceipt, c.GetAllowToken,
		} {
			receipt, err := get(context.Background(), 5)
			if err != nil {
				t.Fatal(err)
			}
			saved, _ := json.Marshal(receipt)
			if string(saved) != `{"budget_limit":9007199254740993,"ratio":0.5,"small":42}` {
				t.Fatalf("E-runs-34: saved %s", saved)
			}
		}
	})
}

// E-runs-36
func TestCaseE_Runs36_M1_OldFailureReceiptIsNotFound(t *testing.T) {
	t.Run("E-runs-36", func(t *testing.T) {
		s := esdkM1Serve(t, esdkM1Answer(404, `{"error":"no failure receipt"}`))
		c := esdkM1Client(t, s, Config{})
		_, err := c.GetFailureReceipt(context.Background(), 4)
		var nf *NotFoundError
		if !errors.As(err, &nf) || s.requests()[0].URL != "/runs/4/failure-receipt" {
			t.Fatalf("E-runs-36: err=%v", err)
		}
	})
}

// E-runs-47
func TestCaseE_Runs47_M1_AuditPDFNotAPDFReturnedAsSent(t *testing.T) {
	t.Run("E-runs-47", func(t *testing.T) {
		for _, text := range []string{"<html>sign in</html>", ""} {
			s := esdkM1Serve(t, esdkM1Answer(200, text, "Content-Type", "text/html"))
			c := esdkM1Client(t, s, Config{})
			var buf bytes.Buffer
			if err := c.DownloadAuditPDF(context.Background(), 5, "", &buf); err != nil || buf.String() != text {
				t.Fatalf("E-runs-47: got %q err=%v", buf.String(), err)
			}
		}
	})
}

// E-runs-51
func TestCaseE_Runs51_M1_NoDeletionReceiptsIsNil(t *testing.T) {
	t.Run("E-runs-51", func(t *testing.T) {
		for _, body := range []string{`{"ok":true}`, `{"ok":true,"receipts":[]}`} {
			s := esdkM1Serve(t, esdkM1Answer(200, body))
			c := esdkM1Client(t, s, Config{})
			receipts, err := c.ListDeletionReceipts(context.Background(), 6)
			if err != nil || len(receipts) != 0 {
				t.Fatalf("E-runs-51: %v %v", receipts, err)
			}
		}
	})
}

// E-runs-54
func TestCaseE_Runs54_M1_ExportOver10000RowsTruncated(t *testing.T) {
	t.Run("E-runs-54", func(t *testing.T) {
		s := esdkM1Serve(t, esdkM1Answer(200, `{"ok":true,"total":10001,"returned":10000,"truncated":true,"runs":[]}`))
		c := esdkM1Client(t, s, Config{})
		out, err := c.ExportRuns(context.Background(), nil)
		if err != nil || !out.Truncated {
			t.Fatalf("E-runs-54: %+v %v", out, err)
		}
	})
}

// E-runs-55
func TestCaseE_Runs55_M1_ExportUnparseableTimeIs400(t *testing.T) {
	t.Run("E-runs-55", func(t *testing.T) {
		s := esdkM1Serve(t, esdkM1Answer(400, `{"error":"from: bad time"}`))
		c := esdkM1Client(t, s, Config{})
		_, err := c.ExportRuns(context.Background(), &ExportRunsParams{From: "yesterday"})
		var api *APIError
		if !errors.As(err, &api) || api.Status != 400 || !strings.Contains(s.requests()[0].URL, "from=yesterday") {
			t.Fatalf("E-runs-55: err=%v", err)
		}
	})
}
