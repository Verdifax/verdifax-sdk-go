package verdifax

// Case list group e_sdk, part m2: SDK methods for publications, accounts and
// keys, the account stop, policies, sign-offs, signals, webhooks, summaries,
// admin routes and the methods parity gaps. Each test carries its case ID
// (business-records/case-list/E-sdks-connector-cli.md) in a comment and as
// its subtest name, and checks that row's right answer against the working
// tree. Requests go to an httptest server on 127.0.0.1.

import (
	"bytes"
	"context"
	"encoding/base64"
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
	esdkM2P       = Hex64("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
	esdkM2R       = Hex64("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb")
	esdkM2H       = Hex64("cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc")
	esdkM2Account = "account-7"
)

var esdkM2Seed = SigningKey(bytes.Repeat([]byte{7}, 32))

type esdkM2Sent struct {
	Method     string
	Path       string
	RequestURI string
	Body       []byte
}

type esdkM2Server struct {
	mu   sync.Mutex
	seen []esdkM2Sent
	srv  *httptest.Server
}

func (s *esdkM2Server) sent() []esdkM2Sent {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]esdkM2Sent(nil), s.seen...)
}

// esdkM2Serve starts a stand-in server whose handler answers each request
// with a status, a body and headers.
func esdkM2Serve(t *testing.T, answer func(r *http.Request, body []byte, n int) (int, string, map[string]string)) *esdkM2Server {
	t.Helper()
	s := &esdkM2Server{}
	s.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		s.mu.Lock()
		s.seen = append(s.seen, esdkM2Sent{r.Method, r.URL.Path, r.RequestURI, body})
		n := len(s.seen)
		s.mu.Unlock()
		status, text, headers := answer(r, body, n)
		if headers["Content-Type"] == "" {
			w.Header().Set("Content-Type", "application/json")
		}
		for k, v := range headers {
			w.Header().Set(k, v)
		}
		w.WriteHeader(status)
		_, _ = io.WriteString(w, text)
	}))
	t.Cleanup(s.srv.Close)
	return s
}

func esdkM2Fixed(t *testing.T, status int, text string) *esdkM2Server {
	return esdkM2Serve(t, func(*http.Request, []byte, int) (int, string, map[string]string) {
		return status, text, nil
	})
}

func esdkM2Client(t *testing.T, s *esdkM2Server, key SigningKey) *Client {
	t.Helper()
	c, err := NewClient(Config{BaseURL: s.srv.URL, APIKey: "k", SigningKey: key, RetryBaseDelay: time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func esdkM2Object(t *testing.T, raw []byte) map[string]any {
	t.Helper()
	var out map[string]any
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatalf("body %q: %v", raw, err)
	}
	return out
}

// ── API errors the server gives, passed on with their status, never retried ──

func TestCaseE_M2_ServerRefusalsAreAPIErrors(t *testing.T) {
	ctx := context.Background()
	cases := []struct {
		id     string
		status int
		call   func(c *Client) error
	}{
		// E-acct-02
		{"E-acct-02", 403, func(c *Client) error { _, err := c.GetRun(ctx, 42); return err }},
		// E-acct-05
		{"E-acct-05", 400, func(c *Client) error { _, err := c.SetAccountTimeZone(ctx, "Mars/Base"); return err }},
		// E-acct-21
		{"E-acct-21", 409, func(c *Client) error {
			_, err := c.CreateAccountKey(ctx, &CreateAccountKeyRequest{Name: "agent", AllowedTools: []string{"verify_record"}})
			return err
		}},
		// E-acct-26
		{"E-acct-26", 409, func(c *Client) error { _, err := c.RegisterRequestKey(ctx); return err }},
		// E-acct-43
		{"E-acct-43", 409, func(c *Client) error {
			_, err := c.DeleteRun(ctx, 42, string(esdkM2H), &OwnerChangeOptions{AccountID: esdkM2Account})
			return err
		}},
		// E-mstop-08
		{"E-mstop-08", 409, func(c *Client) error {
			_, err := c.StopAccount(ctx, &StopAccountOptions{KeyID: 12, AccountID: esdkM2Account})
			return err
		}},
		// E-mstop-10
		{"E-mstop-10", 403, func(c *Client) error { _, err := c.StopAccount(ctx, &StopAccountOptions{Unsigned: true}); return err }},
		// E-mstop-14
		{"E-mstop-14", 409, func(c *Client) error {
			_, err := c.ResumeAccount(ctx, &ResumeAccountOptions{LiftsSequence: 5, KeyID: 12, AccountID: esdkM2Account})
			return err
		}},
		// E-sig-06
		{"E-sig-06", 429, func(c *Client) error {
			_, err := c.GetSignals(ctx, &GetSignalsOptions{Wait: 10 * time.Second})
			return err
		}},
		// E-wh-06
		{"E-wh-06", 409, func(c *Client) error {
			_, err := c.CreateWebhook(ctx, "https://hooks.example.com/v", nil, &OwnerChangeOptions{AccountID: esdkM2Account})
			return err
		}},
		// E-wh-07
		{"E-wh-07", 400, func(c *Client) error {
			_, err := c.CreateWebhook(ctx, "https://Hooks.Example.com/v", nil, &OwnerChangeOptions{AccountID: esdkM2Account})
			return err
		}},
		// E-sum-04
		{"E-sum-04/too-recent", 422, func(c *Client) error {
			_, err := c.CreateSummary(ctx, "2026-12-07T00:00:00Z", "2026-12-07T23:59:00Z")
			return err
		}},
		// E-sum-04
		{"E-sum-04/reversed", 400, func(c *Client) error {
			_, err := c.CreateSummary(ctx, "2026-12-02T00:00:00Z", "2026-12-01T00:00:00Z")
			return err
		}},
		// E-adm-09
		{"E-adm-09", 409, func(c *Client) error { _, err := c.AdminDeleteRun(ctx, 42); return err }},
		// E-adm-14
		{"E-adm-14", 409, func(c *Client) error { _, err := c.AdminStopAccount(ctx, 7, nil); return err }},
		// E-adm-16
		{"E-adm-16", 409, func(c *Client) error {
			_, err := c.AdminResumeAccount(ctx, 7, &AdminResumeAccountOptions{LiftsSequence: 5})
			return err
		}},
		// E-adm-20
		{"E-adm-20/owner-key", 403, func(c *Client) error {
			_, err := c.AdminErase(ctx, &AdminEraseRequest{RunID: 42, FieldPath: "payload", CiphertextHash: esdkM2H})
			return err
		}},
	}
	for _, tc := range cases {
		t.Run(tc.id, func(t *testing.T) {
			message := "refused for " + tc.id
			s := esdkM2Fixed(t, tc.status, `{"ok":false,"error":"`+message+`"}`)
			c, err := NewClient(Config{BaseURL: s.srv.URL, APIKey: "k", SigningKey: esdkM2Seed, MaxRetries: -1})
			if err != nil {
				t.Fatal(err)
			}
			callErr := tc.call(c)
			var apiErr *APIError
			if !errors.As(callErr, &apiErr) || apiErr.Status != tc.status || apiErr.Message != message {
				t.Fatalf("err = %v, want APIError %d %q", callErr, tc.status, message)
			}
			if n := len(s.sent()); n != 1 {
				t.Fatalf("%d requests, want 1", n)
			}
		})
	}
}

// Go gives a 404 its own typed error.
func TestCaseE_M2_NotFoundIsTyped(t *testing.T) {
	ctx := context.Background()
	cases := []struct {
		id   string
		call func(c *Client) error
	}{
		// E-pub-04
		{"E-pub-04/publish", func(c *Client) error { _, err := c.PublishRun(ctx, 42); return err }},
		// E-pub-04
		{"E-pub-04/unpublish", func(c *Client) error { _, err := c.UnpublishRun(ctx, 42); return err }},
		// E-pub-08
		{"E-pub-08/receipt", func(c *Client) error { _, err := c.GetPublicReceiptByToken(ctx, strings.Repeat("0", 32)); return err }},
		// E-pub-08
		{"E-pub-08/bundle", func(c *Client) error { _, err := c.GetPublicBundleByToken(ctx, strings.Repeat("0", 32)); return err }},
		// E-sum-11
		{"E-sum-11", func(c *Client) error { _, err := c.GetSummary(ctx, 9); return err }},
		// E-adm-20
		{"E-adm-20/not-its-run", func(c *Client) error {
			_, err := c.AdminErase(ctx, &AdminEraseRequest{RunID: 42, FieldPath: "payload", CiphertextHash: esdkM2H})
			return err
		}},
		// E-mpar-07
		{"E-mpar-07", func(c *Client) error { _, err := c.GetRun(ctx, 5); return err }},
	}
	for _, tc := range cases {
		t.Run(tc.id, func(t *testing.T) {
			s := esdkM2Fixed(t, 404, `{"error":"not found"}`)
			callErr := tc.call(esdkM2Client(t, s, nil))
			var nf *NotFoundError
			if !errors.As(callErr, &nf) {
				t.Fatalf("err = %v, want NotFoundError", callErr)
			}
			if n := len(s.sent()); n != 1 {
				t.Fatalf("%d requests, want 1", n)
			}
		})
	}
}

// ── publications ──────────────────────────────────────────────────────────────

func TestCaseE_Pub02_PublishingAPublicRecordReturnsItAsIs(t *testing.T) {
	t.Run("E-pub-02", func(t *testing.T) {
		s := esdkM2Fixed(t, 200, `{"ok":true,"run_id":42,"public":true,"publication":null,"verify_url":"v"}`)
		got, err := esdkM2Client(t, s, nil).PublishRun(context.Background(), 42)
		if err != nil || !got.Public || got.Publication != nil {
			t.Fatalf("got %+v, %v", got, err)
		}
		if sent := s.sent(); sent[0].Method != "POST" || sent[0].Path != "/account/runs/42/publish" {
			t.Fatalf("sent %+v", sent[0])
		}
	})
}

func TestCaseE_Pub05_PublishWithABadRunIDSendsNothing(t *testing.T) {
	t.Run("E-pub-05", func(t *testing.T) {
		s := esdkM2Fixed(t, 200, `{"ok":true}`)
		c := esdkM2Client(t, s, nil)
		for _, bad := range []int64{0, -1} {
			if _, err := c.PublishRun(context.Background(), bad); err == nil {
				t.Fatalf("publish %d sent", bad)
			}
			if _, err := c.UnpublishRun(context.Background(), bad); err == nil {
				t.Fatalf("unpublish %d sent", bad)
			}
		}
		if n := len(s.sent()); n != 0 {
			t.Fatalf("%d requests", n)
		}
	})
}

func TestCaseE_Pub09_UnicodeTokensStayOneSegment(t *testing.T) {
	// E-pub-09: a unicode token is escaped into one segment. The "." and ".."
	// part is an open finding (caselist_e_sdk_m2_open_test.go).
	t.Run("E-pub-09", func(t *testing.T) {
		s := esdkM2Fixed(t, 200, `{}`)
		if _, err := esdkM2Client(t, s, nil).GetPublicBundleByToken(context.Background(), "tök/en"); err != nil {
			t.Fatal(err)
		}
		if got := s.sent()[0].RequestURI; got != "/public/runs/t%C3%B6k%2Fen/bundle.json" {
			t.Fatalf("request URI %q", got)
		}
	})
}

func TestCaseE_Pub11_AnEmptyTokenSendsNothing(t *testing.T) {
	t.Run("E-pub-11", func(t *testing.T) {
		s := esdkM2Fixed(t, 200, `{}`)
		c := esdkM2Client(t, s, nil)
		ctx := context.Background()
		if _, err := c.GetPublicReceiptByToken(ctx, ""); err == nil {
			t.Fatal("receipt sent")
		}
		if _, err := c.GetPublicBundleByToken(ctx, ""); err == nil {
			t.Fatal("bundle sent")
		}
		if _, err := c.GetPublicSignOffByToken(ctx, ""); err == nil {
			t.Fatal("sign-off sent")
		}
		if n := len(s.sent()); n != 0 {
			t.Fatalf("%d requests", n)
		}
	})
}

// ── account and keys ──────────────────────────────────────────────────────────

func TestCaseE_Acct04_GoCountsTimeZoneBytes(t *testing.T) {
	// E-acct-04: Go counts bytes, and its message says characters.
	t.Run("E-acct-04", func(t *testing.T) {
		s := esdkM2Fixed(t, 200, `{"ok":true}`)
		c := esdkM2Client(t, s, nil)
		ctx := context.Background()
		if _, err := c.SetAccountTimeZone(ctx, strings.Repeat("a", 65)); err == nil || !strings.Contains(err.Error(), "64 characters") {
			t.Fatalf("65 bytes: %v", err)
		}
		if _, err := c.SetAccountTimeZone(ctx, strings.Repeat("é", 33)); err == nil {
			t.Fatal("33 characters, 66 bytes, were sent")
		}
		if _, err := c.SetAccountTimeZone(ctx, strings.Repeat("é", 32)); err != nil {
			t.Fatal(err)
		}
		if n := len(s.sent()); n != 1 {
			t.Fatalf("%d requests", n)
		}
	})
}

func TestCaseE_Acct10_ASettingAnswerWithNoChangeIsAnError(t *testing.T) {
	t.Run("E-acct-10", func(t *testing.T) {
		s := esdkM2Serve(t, func(r *http.Request, _ []byte, _ int) (int, string, map[string]string) {
			if r.Method == "GET" {
				return 200, `{"ok":true,"account_id":"account-7"}`, nil
			}
			return 200, `{"ok":true,"setting":"verdifax-deletion","value":"blocked"}`, nil
		})
		if _, err := esdkM2Client(t, s, esdkM2Seed).SetAccountSetting(context.Background(), "verdifax-deletion", "blocked", nil); err == nil {
			t.Fatal("no error")
		}
	})
}

// E-acct-16: an empty or blank name is refused before sending, as Python
// does and as the server refuses it (accounts.go:285-288).
func TestCaseE_Acct16_GoRefusesAnEmptyOrBlankName(t *testing.T) {
	t.Run("E-acct-16", func(t *testing.T) {
		s := esdkM2Fixed(t, 200, `{"ok":true,"id":3,"secret":"s"}`)
		c := esdkM2Client(t, s, nil)
		ctx := context.Background()
		for _, name := range []string{"", "   ", "\t\n"} {
			var validation *ValidationError
			if _, err := c.CreateAccountKey(ctx, &CreateAccountKeyRequest{Name: name}); !errors.As(err, &validation) {
				t.Fatalf("name %q: err %v", name, err)
			}
		}
		if len(s.sent()) != 0 {
			t.Fatalf("sent %d", len(s.sent()))
		}
		if _, err := c.CreateAccountKey(ctx, &CreateAccountKeyRequest{Name: " build bot "}); err != nil {
			t.Fatalf("a name with text was refused: %v", err)
		}
	})
}

func TestCaseE_Acct26_A409KeepsTheMessageAndIsNotRetried(t *testing.T) {
	t.Run("E-acct-26", func(t *testing.T) {
		msg := "the request key changed since this change was signed"
		s := esdkM2Fixed(t, 409, `{"error":"`+msg+`"}`)
		_, err := esdkM2Client(t, s, esdkM2Seed).RegisterRequestKey(context.Background())
		var apiErr *APIError
		if !errors.As(err, &apiErr) || apiErr.Message != msg {
			t.Fatalf("err = %v", err)
		}
		if n := len(s.sent()); n != 1 {
			t.Fatalf("%d requests", n)
		}
	})
}

func TestCaseE_Acct31_ClearRequestKeyWithNoSigningKeySendsNoBody(t *testing.T) {
	t.Run("E-acct-31", func(t *testing.T) {
		s := esdkM2Fixed(t, 200, `{"ok":true}`)
		if err := esdkM2Client(t, s, nil).ClearRequestKey(context.Background()); err != nil {
			t.Fatal(err)
		}
		if sent := s.sent()[0]; sent.Method != "DELETE" || len(sent.Body) != 0 {
			t.Fatalf("sent %s with body %q", sent.Method, sent.Body)
		}
	})
}

func TestCaseE_Acct40_AccountCSVWithAndWithoutItsCounts(t *testing.T) {
	t.Run("E-acct-40", func(t *testing.T) {
		text := "run_id,status\n1,completed\n"
		headerSets := []map[string]string{
			{"X-Verdifax-Total": "1", "X-Verdifax-Truncated": "true"},
			{},
			{"X-Verdifax-Total": "1"},
			{"X-Verdifax-Total": "x", "X-Verdifax-Truncated": "false"},
		}
		s := esdkM2Serve(t, func(_ *http.Request, _ []byte, n int) (int, string, map[string]string) {
			h := map[string]string{"Content-Type": "text/csv"}
			for k, v := range headerSets[n-1] {
				h[k] = v
			}
			return 200, text, h
		})
		c := esdkM2Client(t, s, nil)
		got, err := c.ExportAccountRunsCSV(context.Background(), nil)
		if err != nil || got.CSV != text || got.Total != 1 || !got.Truncated {
			t.Fatalf("got %+v, %v", got, err)
		}
		if s.sent()[0].Path != "/account/runs/export" {
			t.Fatalf("path %s", s.sent()[0].Path)
		}
		for i := 1; i < len(headerSets); i++ {
			if _, err := c.ExportAccountRunsCSV(context.Background(), nil); err == nil || !strings.Contains(err.Error(), "ExportAccountRuns") {
				t.Fatalf("headers %v: %v", headerSets[i], err)
			}
		}
	})
}

// ── account stop ──────────────────────────────────────────────────────────────

func esdkM2StopServer(t *testing.T, holds string) *esdkM2Server {
	return esdkM2Serve(t, func(r *http.Request, body []byte, _ int) (int, string, map[string]string) {
		switch {
		case r.Method == "GET" && r.URL.Path == "/account":
			return 200, `{"ok":true,"account_id":"account-7"}`, nil
		case r.Method == "GET" && r.URL.Path == "/account/keys":
			return 200, `{"ok":true,"keys":[{"id":12,"owner":true,"revoked":false}]}`, nil
		case r.Method == "GET" && r.URL.Path == "/account/stop":
			return 200, `{"ok":true,"stopped":true,"holds":` + holds + `}`, nil
		}
		return 200, `{"ok":true,"stopped":true,"account_stop":{"format":"verdifax.account-stop.v1"}}`, nil
	})
}

func esdkM2Find(sent []esdkM2Sent, method, path string) *esdkM2Sent {
	for i := range sent {
		if sent[i].Method == method && sent[i].Path == path {
			return &sent[i]
		}
	}
	return nil
}

func TestCaseE_Mstop07_GoIgnoresKeyAndAccountOnAnUnsignedStop(t *testing.T) {
	// E-mstop-07
	// E-mpar-18
	for _, id := range []string{"E-mstop-07", "E-mpar-18"} {
		t.Run(id, func(t *testing.T) {
			s := esdkM2StopServer(t, `[]`)
			_, _ = esdkM2Client(t, s, nil).StopAccount(context.Background(), &StopAccountOptions{Unsigned: true, AccountID: "7"})
			sent := s.sent()
			if len(sent) != 1 || sent[0].Path != "/account/stop" {
				t.Fatalf("sent %+v", sent)
			}
			if body := esdkM2Object(t, sent[0].Body); body["owner_signature"] != nil {
				t.Fatalf("body %v", body)
			}
		})
	}
}

func TestCaseE_Mstop13_ResumeWithNoOwnerStopSendsNothing(t *testing.T) {
	t.Run("E-mstop-13", func(t *testing.T) {
		s := esdkM2StopServer(t, `[{"holder":"verdifax","stop_sequence":5}]`)
		_, err := esdkM2Client(t, s, esdkM2Seed).ResumeAccount(context.Background(), nil)
		if err == nil || !strings.Contains(err.Error(), "no owner stop") {
			t.Fatalf("err = %v", err)
		}
		if esdkM2Find(s.sent(), "POST", "/account/resume") != nil {
			t.Fatal("resume sent")
		}
	})
}

func TestCaseE_Mstop15And17_GoLiftsTheLastOwnerHoldNeverVerdifaxs(t *testing.T) {
	// E-mstop-15: both stops stand; only an owner hold is named.
	// E-mstop-17: Go takes the last owner hold (the others take the first).
	for _, id := range []string{"E-mstop-15", "E-mstop-17"} {
		t.Run(id, func(t *testing.T) {
			s := esdkM2StopServer(t, `[{"holder":"owner","stop_sequence":30},{"holder":"verdifax","stop_sequence":5},{"holder":"owner","stop_sequence":41}]`)
			_, _ = esdkM2Client(t, s, esdkM2Seed).ResumeAccount(context.Background(), nil)
			post := esdkM2Find(s.sent(), "POST", "/account/resume")
			if post == nil {
				t.Fatal("no resume sent")
			}
			if got := esdkM2Object(t, post.Body)["lifts_sequence"]; got != float64(41) {
				t.Fatalf("lifts_sequence %v, want 41", got)
			}
		})
	}
}

// ── policies ──────────────────────────────────────────────────────────────────

func TestCaseE_Pol03_GoRefusesEmptyAndInvalidUTF8(t *testing.T) {
	t.Run("E-pol-03", func(t *testing.T) {
		s := esdkM2Fixed(t, 201, `{"ok":true}`)
		c := esdkM2Client(t, s, nil)
		for _, doc := range []string{"", "rule \xff"} {
			if _, err := c.UploadPolicy(context.Background(), doc); err == nil {
				t.Fatalf("%q sent", doc)
			}
		}
		if n := len(s.sent()); n != 0 {
			t.Fatalf("%d requests", n)
		}
	})
}

func TestCaseE_Pol08_GoSendsADocumentHashUnchecked(t *testing.T) {
	t.Run("E-pol-08", func(t *testing.T) {
		s := esdkM2Fixed(t, 200, `{"ok":true}`)
		if _, err := esdkM2Client(t, s, nil).TestPolicy(context.Background(), &PolicyTestRequest{DocumentHash: "zz"}); err != nil {
			t.Fatal(err)
		}
		if got := esdkM2Object(t, s.sent()[0].Body)["document_hash"]; got != "zz" {
			t.Fatalf("sent %v", got)
		}
	})
}

func TestCaseE_Pol09And10_DeclaredFlagAndEmptyInputs(t *testing.T) {
	// E-pol-09: true sends true, false sends nothing; Go's bool type admits no other value.
	// E-pol-10: empty inputs go as {}.
	for _, id := range []string{"E-pol-09", "E-pol-10"} {
		t.Run(id, func(t *testing.T) {
			s := esdkM2Fixed(t, 200, `{"ok":true}`)
			c := esdkM2Client(t, s, nil)
			ctx := context.Background()
			if _, err := c.TestPolicy(ctx, &PolicyTestRequest{Document: "d", AIOutputDeclared: true}); err != nil {
				t.Fatal(err)
			}
			if _, err := c.TestPolicy(ctx, &PolicyTestRequest{Document: "d", Inputs: map[string]any{}}); err != nil {
				t.Fatal(err)
			}
			sent := s.sent()
			if esdkM2Object(t, sent[0].Body)["ai_output_declared"] != true {
				t.Fatalf("true not sent: %s", sent[0].Body)
			}
			if _, has := esdkM2Object(t, sent[1].Body)["ai_output_declared"]; has {
				t.Fatalf("false sent: %s", sent[1].Body)
			}
			for _, one := range sent {
				if !bytes.Contains(one.Body, []byte(`"inputs":{}`)) {
					t.Fatalf("inputs not {}: %s", one.Body)
				}
			}
		})
	}
}

func esdkM2PolicyServer(t *testing.T, newest, activate string) *esdkM2Server {
	return esdkM2Serve(t, func(r *http.Request, _ []byte, _ int) (int, string, map[string]string) {
		if r.Method == "GET" {
			return 200, `{"ok":true,"chain_id":"key-3","newest_activation_hash":"` + newest + `","policies":[]}`, nil
		}
		return 200, activate, nil
	})
}

func TestCaseE_Pol17_GoRaisesOnAnAnswerWithNoActivation(t *testing.T) {
	t.Run("E-pol-17", func(t *testing.T) {
		s := esdkM2PolicyServer(t, strings.Repeat("0", 64), `{"ok":true}`)
		if _, err := esdkM2Client(t, s, nil).ActivatePolicy(context.Background(), string(esdkM2H)); err == nil {
			t.Fatal("no error")
		}
	})
}

func TestCaseE_Mpar13_GoRefusesANewestActivationHashNotHex(t *testing.T) {
	t.Run("E-mpar-13", func(t *testing.T) {
		s := esdkM2PolicyServer(t, strings.Repeat("z", 64), `{"ok":true}`)
		if _, err := esdkM2Client(t, s, esdkM2Seed).ActivatePolicy(context.Background(), string(esdkM2H)); err == nil {
			t.Fatal("no error")
		}
		if esdkM2Find(s.sent(), "POST", "/policies/"+string(esdkM2H)+"/activate") != nil {
			t.Fatal("activation sent")
		}
	})
}

func TestCaseE_Mpar14_GoDoesNotCheckTheActivationOrPublishAnswer(t *testing.T) {
	// E-mpar-14: Go returns an activation naming another document and
	// previous hash, and a publish answer that says not public, unchecked.
	t.Run("E-mpar-14", func(t *testing.T) {
		other := strings.Repeat("e", 64)
		s := esdkM2PolicyServer(t, strings.Repeat("0", 64),
			`{"ok":true,"activation":{"format":"verdifax.policy-activation.v1","document_hash":"`+other+`","previous_activation_hash":"`+other+`"}}`)
		got, err := esdkM2Client(t, s, esdkM2Seed).ActivatePolicy(context.Background(), string(esdkM2H))
		if err != nil || string(got.DocumentHash) != other {
			t.Fatalf("got %+v, %v", got, err)
		}
		p := esdkM2Fixed(t, 200, `{"ok":true,"run_id":99,"public":false}`)
		pub, pubErr := esdkM2Client(t, p, nil).PublishRun(context.Background(), 42)
		if pubErr != nil || pub.RunID != 99 || pub.Public {
			t.Fatalf("got %+v, %v", pub, pubErr)
		}
	})
}

// ── sign-offs ─────────────────────────────────────────────────────────────────

func TestCaseE_So04_TheTrimmedNameIsMeasuredAndTheWholeNameSent(t *testing.T) {
	t.Run("E-so-04", func(t *testing.T) {
		s := esdkM2Fixed(t, 201, `{"ok":true,"id":1}`)
		c := esdkM2Client(t, s, nil)
		approver := SigningKey(bytes.Repeat([]byte{9}, 32))
		name := "  " + strings.Repeat("n", 200) + "  "
		if _, err := c.RegisterApprover(context.Background(), &RegisterApproverRequest{Name: name, ApproverKey: approver}); err != nil {
			t.Fatal(err)
		}
		if _, err := c.RegisterApprover(context.Background(), &RegisterApproverRequest{Name: " " + strings.Repeat("n", 201) + " ", ApproverKey: approver}); err == nil {
			t.Fatal("201 bytes trimmed were sent")
		}
		sent := s.sent()
		if len(sent) != 1 || esdkM2Object(t, sent[0].Body)["name"] != name {
			t.Fatalf("sent %d, body %s", len(sent), sent[0].Body)
		}
	})
}

func TestCaseE_So20_ARunWithNoSignOffsGivesAnEmptyList(t *testing.T) {
	t.Run("E-so-20", func(t *testing.T) {
		for _, body := range []string{`[]`, `null`} {
			s := esdkM2Fixed(t, 200, body)
			got, err := esdkM2Client(t, s, nil).GetSignOffs(context.Background(), 42, nil)
			if err != nil || got == nil || len(got) != 0 {
				t.Fatalf("%s: got %v, %v", body, got, err)
			}
		}
	})
}

func TestCaseE_So23_SignOffNumbersPast2To53AreKeptExactly(t *testing.T) {
	t.Run("E-so-23", func(t *testing.T) {
		text := `[{"format":"verdifax.signoff.v1","sequence":9007199254740993}]`
		s := esdkM2Fixed(t, 200, text)
		c := esdkM2Client(t, s, nil)
		list, err := c.GetSignOffs(context.Background(), 42, nil)
		if err != nil || list[0].Sequence != 9007199254740993 {
			t.Fatalf("got %v, %v", list, err)
		}
		history, histErr := c.GetSignOffHistory(context.Background())
		if histErr != nil || !bytes.Contains(history, []byte("9007199254740993")) {
			t.Fatalf("history %s, %v", history, histErr)
		}
	})
}

// ── signals and webhooks ──────────────────────────────────────────────────────

func TestCaseE_Sig13_GoHasNoClientPause(t *testing.T) {
	// E-sig-13: Go reads Wait 0 as the default long wait and reads the next
	// page straight after an empty one, with no pause of its own.
	t.Run("E-sig-13", func(t *testing.T) {
		pages := []string{signalPageJSON(0, 0), signalPageJSON(1, 1, 1)}
		var times []time.Time
		var mu sync.Mutex
		s := esdkM2Serve(t, func(_ *http.Request, _ []byte, n int) (int, string, map[string]string) {
			mu.Lock()
			times = append(times, time.Now())
			mu.Unlock()
			return 200, pages[min(n, len(pages))-1], nil
		})
		err := esdkM2Client(t, s, nil).FollowSignals(context.Background(), 0, &FollowSignalsOptions{Wait: 0}, func(SignalEvent) error {
			return ErrStopFollowing
		})
		if err != nil {
			t.Fatal(err)
		}
		sent := s.sent()
		if len(sent) != 2 || !strings.Contains(sent[0].RequestURI, "wait=25") {
			t.Fatalf("sent %+v", sent)
		}
		if gap := times[1].Sub(times[0]); gap > 500*time.Millisecond {
			t.Fatalf("paused %v after an empty page", gap)
		}
	})
}

func TestCaseE_Wh02_GoAlwaysSendsTypes(t *testing.T) {
	// E-wh-02
	// E-mpar-16
	for _, id := range []string{"E-wh-02", "E-mpar-16"} {
		t.Run(id, func(t *testing.T) {
			s := esdkM2Fixed(t, 200, `{"ok":true}`)
			c := esdkM2Client(t, s, esdkM2Seed)
			opts := &OwnerChangeOptions{AccountID: esdkM2Account}
			_, _ = c.CreateWebhook(context.Background(), "https://hooks.example.com/v", nil, opts)
			_, _ = c.CreateWebhook(context.Background(), "https://hooks.example.com/v", []string{}, opts)
			for _, one := range s.sent() {
				if !bytes.Contains(one.Body, []byte(`"types":[]`)) {
					t.Fatalf("body %s", one.Body)
				}
			}
		})
	}
}

func TestCaseE_Wh03_BadWebhookInputSendsNothing(t *testing.T) {
	t.Run("E-wh-03", func(t *testing.T) {
		s := esdkM2Fixed(t, 200, `{"ok":true}`)
		c := esdkM2Client(t, s, esdkM2Seed)
		opts := &OwnerChangeOptions{AccountID: esdkM2Account}
		for _, tc := range []struct {
			url   string
			types []string
		}{
			{"http://hooks.example.com/v", nil},
			{"hooks.example.com", nil},
			{"https://hooks.example.com/v", []string{"run.refused", "run.refused"}},
			{"https://hooks.example.com/v", []string{"no.such.kind"}},
		} {
			if _, err := c.CreateWebhook(context.Background(), tc.url, tc.types, opts); err == nil {
				t.Fatalf("%v sent", tc)
			}
		}
		if n := len(s.sent()); n != 0 {
			t.Fatalf("%d requests", n)
		}
	})
}

// ── summaries ─────────────────────────────────────────────────────────────────

func TestCaseE_Sum08_ASummaryListWithNoListIsAnError(t *testing.T) {
	t.Run("E-sum-08", func(t *testing.T) {
		s := esdkM2Fixed(t, 200, `{"ok":true}`)
		if _, err := esdkM2Client(t, s, nil).ListSummaries(context.Background(), 0); err == nil {
			t.Fatal("no error")
		}
	})
}

func TestCaseE_Sum13_GoTreatsTargetZeroAsNotGiven(t *testing.T) {
	t.Run("E-sum-13", func(t *testing.T) {
		s := esdkM2Fixed(t, 200, `{"form":"`+ResponseTimesForm+`"}`)
		if _, err := esdkM2Client(t, s, nil).GetResponseTimes(context.Background(), "2026-12-01T00:00:00Z", "2026-12-02T00:00:00Z", &ResponseTimesOptions{Target: 0}); err != nil {
			t.Fatal(err)
		}
		if uri := s.sent()[0].RequestURI; strings.Contains(uri, "target") {
			t.Fatalf("sent %s", uri)
		}
	})
}

// ── admin ─────────────────────────────────────────────────────────────────────

func TestCaseE_Adm04_AdminCreateKeyNameAndAccount(t *testing.T) {
	// E-adm-04: empty refused; blank sent; account 0 left out.
	t.Run("E-adm-04", func(t *testing.T) {
		s := esdkM2Fixed(t, 200, `{"ok":true}`)
		c := esdkM2Client(t, s, nil)
		ctx := context.Background()
		if _, err := c.AdminCreateKey(ctx, ""); err == nil {
			t.Fatal("empty sent")
		}
		if _, err := c.AdminCreateKey(ctx, "  ", AdminCreateKeyOptions{AccountID: 0}); err != nil {
			t.Fatal(err)
		}
		sent := s.sent()
		if len(sent) != 1 || string(sent[0].Body) != `{"name":"  "}` {
			t.Fatalf("sent %+v", sent)
		}
	})
}

func TestCaseE_Adm10_GoAcceptsAnAnswerWithNoTombstone(t *testing.T) {
	t.Run("E-adm-10", func(t *testing.T) {
		s := esdkM2Fixed(t, 200, `{"ok":true,"run_id":42,"deleted":true}`)
		got, err := esdkM2Client(t, s, nil).AdminDeleteRun(context.Background(), 42)
		if err != nil || got.RunDeletion != nil {
			t.Fatalf("got %+v, %v", got, err)
		}
	})
}

func TestCaseE_Adm18_AdminEraseRefusesBadInput(t *testing.T) {
	t.Run("E-adm-18", func(t *testing.T) {
		s := esdkM2Fixed(t, 200, `{"ok":true}`)
		c := esdkM2Client(t, s, nil)
		for _, req := range []*AdminEraseRequest{
			{RunID: 42, FieldPath: "", CiphertextHash: esdkM2H},
			{RunID: 42, FieldPath: "payload", CiphertextHash: "zz"},
			{RunID: 0, FieldPath: "payload", CiphertextHash: esdkM2H},
		} {
			if _, err := c.AdminErase(context.Background(), req); err == nil {
				t.Fatalf("%+v sent", req)
			}
		}
		if n := len(s.sent()); n != 0 {
			t.Fatalf("%d requests", n)
		}
	})
}

// ── methods parity gaps ───────────────────────────────────────────────────────

const esdkM2RunAnswer = `{"ok":true,"run_id":1,"record_hash":"9999999999999999999999999999999999999999999999999999999999999999","manifest":{"ManifestHash":"9999999999999999999999999999999999999999999999999999999999999999"}}`

func TestCaseE_Mpar01_GoAttestBase64sEveryBytePayload(t *testing.T) {
	t.Run("E-mpar-01", func(t *testing.T) {
		s := esdkM2Fixed(t, 200, esdkM2RunAnswer)
		_, _ = esdkM2Client(t, s, nil).Attest(context.Background(), &AttestRequest{
			Payload: []byte("héllo"), ProgramID: esdkM2P, RouteID: "r", RegistryRecordHash: esdkM2R,
		})
		body := esdkM2Object(t, s.sent()[0].Body)
		if body["payload"] != base64.StdEncoding.EncodeToString([]byte("héllo")) || body["payload_text"] != nil {
			t.Fatalf("body %v", body)
		}
	})
}

func TestCaseE_Mpar02_GoRefusesAnEmptyPayload(t *testing.T) {
	t.Run("E-mpar-02", func(t *testing.T) {
		s := esdkM2Fixed(t, 200, esdkM2RunAnswer)
		c := esdkM2Client(t, s, nil)
		if _, err := c.Execute(context.Background(), &ExecuteRequest{ProgramID: esdkM2P, RouteID: "r", RegistryRecordHash: esdkM2R}); err == nil {
			t.Fatal("execute sent")
		}
		if _, err := c.Attest(context.Background(), &AttestRequest{ProgramID: esdkM2P, RouteID: "r", RegistryRecordHash: esdkM2R}); err == nil {
			t.Fatal("attest sent")
		}
		if n := len(s.sent()); n != 0 {
			t.Fatalf("%d requests", n)
		}
	})
}

func TestCaseE_Mpar04_GoTypesAndRefusesIDsBelowOne(t *testing.T) {
	// E-mpar-04: run ids are int64, so non-integers cannot be passed; 0 and
	// negatives are refused.
	t.Run("E-mpar-04", func(t *testing.T) {
		s := esdkM2Fixed(t, 200, `{}`)
		c := esdkM2Client(t, s, nil)
		for _, bad := range []int64{0, -3} {
			if _, err := c.GetRun(context.Background(), bad); err == nil {
				t.Fatalf("%d sent", bad)
			}
		}
		if n := len(s.sent()); n != 0 {
			t.Fatalf("%d requests", n)
		}
	})
}

func TestCaseE_Mpar05_GoDropsZeroAndNegativePaging(t *testing.T) {
	t.Run("E-mpar-05", func(t *testing.T) {
		s := esdkM2Fixed(t, 200, `{"ok":true,"runs":[],"total":0}`)
		c := esdkM2Client(t, s, nil)
		_, _, _ = c.ListRuns(context.Background(), &ListRunsParams{Limit: 0, Offset: -1})
		_, _, _ = c.ListAccountRuns(context.Background(), &ListRunsParams{Limit: -1, Offset: 0})
		for _, one := range s.sent() {
			if strings.Contains(one.RequestURI, "limit") || strings.Contains(one.RequestURI, "offset") {
				t.Fatalf("sent %s", one.RequestURI)
			}
		}
	})
}

func TestCaseE_Mpar06_GoReturnsNilForAMissingList(t *testing.T) {
	t.Run("E-mpar-06", func(t *testing.T) {
		s := esdkM2Fixed(t, 200, `{"ok":true}`)
		c := esdkM2Client(t, s, nil)
		ctx := context.Background()
		runs, _, err := c.ListRuns(ctx, nil)
		if err != nil || runs != nil {
			t.Fatalf("runs %v, %v", runs, err)
		}
		keys, keysErr := c.AdminListKeys(ctx)
		if keysErr != nil || keys != nil {
			t.Fatalf("keys %v, %v", keys, keysErr)
		}
		receipts, recErr := c.ListDeletionReceipts(ctx, 42)
		if recErr != nil || receipts != nil {
			t.Fatalf("receipts %v, %v", receipts, recErr)
		}
	})
}

func TestCaseE_Mpar08_GoMapDecodesKeepNumbersPast2To53(t *testing.T) {
	// E-mpar-08: the case list says Go's map decodes round these numbers; the
	// working tree decodes a sealed map with json.Number, so the number is
	// kept exactly, as Python and Node keep it.
	t.Run("E-mpar-08", func(t *testing.T) {
		s := esdkM2Fixed(t, 200, `{"ok":true,"sequence":9007199254740993}`)
		got, err := esdkM2Client(t, s, nil).GetDenyReceipt(context.Background(), 42)
		if err != nil {
			t.Fatal(err)
		}
		if n, isNumber := got["sequence"].(json.Number); !isNumber || n.String() != "9007199254740993" {
			t.Fatalf("sequence %v (%T)", got["sequence"], got["sequence"])
		}
	})
}

// E-mpar-09: since the E-exec-18 fix, Go refuses an attested_context key
// the server does not read before sending, as Python, Node and R do.
func TestCaseE_Mpar09_GoRefusesAnUnknownAttestedContextKey(t *testing.T) {
	t.Run("E-mpar-09", func(t *testing.T) {
		s := esdkM2Fixed(t, 200, esdkM2RunAnswer)
		_, err := esdkM2Client(t, s, nil).Execute(context.Background(), &ExecuteRequest{
			PayloadText: "p", ProgramID: esdkM2P, RouteID: "r", RegistryRecordHash: esdkM2R,
			AttestedContext: map[string]any{"no_such_field": "x"},
		})
		var validation *ValidationError
		if !errors.As(err, &validation) || len(s.sent()) != 0 {
			t.Fatalf("err %v, sent %+v", err, s.sent())
		}
	})
}

func TestCaseE_Mpar10_GoRefusesAnOriginHashInAMapOfAny(t *testing.T) {
	// E-mpar-10: refused when origin is a map[string]any; the map[string]string
	// form is tested in caselist_e_sdk_fixed_test.go.
	t.Run("E-mpar-10", func(t *testing.T) {
		s := esdkM2Fixed(t, 200, esdkM2RunAnswer)
		_, err := esdkM2Client(t, s, nil).Execute(context.Background(), &ExecuteRequest{
			PayloadText: "p", ProgramID: esdkM2P, RouteID: "r", RegistryRecordHash: esdkM2R,
			RequestSubstance: map[string]any{"origin": map[string]any{"source_ip_hash": string(esdkM2H)}},
		})
		if err == nil || len(s.sent()) != 0 {
			t.Fatalf("err %v, sent %d", err, len(s.sent()))
		}
	})
}

func TestCaseE_Mpar11_GoAttestRefusesBothPayloads(t *testing.T) {
	// E-mpar-11: Attest refuses both; Execute and batch rows are tested in
	// caselist_e_sdk_fixed_test.go.
	t.Run("E-mpar-11", func(t *testing.T) {
		s := esdkM2Fixed(t, 200, esdkM2RunAnswer)
		_, err := esdkM2Client(t, s, nil).Attest(context.Background(), &AttestRequest{
			Payload: []byte("p"), PayloadText: "p", ProgramID: esdkM2P, RouteID: "r", RegistryRecordHash: esdkM2R,
		})
		if err == nil || len(s.sent()) != 0 {
			t.Fatalf("err %v, sent %d", err, len(s.sent()))
		}
	})
}

func TestCaseE_Mpar12_GoSendsAnEmptyPolicyContext(t *testing.T) {
	t.Run("E-mpar-12", func(t *testing.T) {
		s := esdkM2Fixed(t, 200, esdkM2RunAnswer)
		_, _ = esdkM2Client(t, s, nil).Execute(context.Background(), &ExecuteRequest{
			PayloadText: "p", ProgramID: esdkM2P, RouteID: "r", RegistryRecordHash: esdkM2R,
			PolicyContext: &PolicyContext{},
		})
		if sent := s.sent(); len(sent) != 1 || !bytes.Contains(sent[0].Body, []byte(`"policy_context":{}`)) {
			t.Fatalf("sent %+v", sent)
		}
	})
}

func TestCaseE_Mpar15_GoSendsAnyTierAndExpiryText(t *testing.T) {
	t.Run("E-mpar-15", func(t *testing.T) {
		s := esdkM2Fixed(t, 200, `{"ok":true,"id":1,"secret":"s"}`)
		c := esdkM2Client(t, s, nil)
		if _, err := c.AdminCreateAccount(context.Background(), &AdminCreateAccountRequest{Name: "n", Tier: "gold", ExpiresAt: "someday"}); err != nil {
			t.Fatal(err)
		}
		if _, err := c.CreateAccountKey(context.Background(), &CreateAccountKeyRequest{Name: "n", ExpiresAt: "someday"}); err != nil {
			t.Fatal(err)
		}
		sent := s.sent()
		if b := esdkM2Object(t, sent[0].Body); b["tier"] != "gold" || b["expires_at"] != "someday" {
			t.Fatalf("body %v", b)
		}
		if b := esdkM2Object(t, sent[1].Body); b["expires_at"] != "someday" {
			t.Fatalf("body %v", b)
		}
	})
}

func TestCaseE_Mpar19_OwnerSignOffReadAndPostReportPDF(t *testing.T) {
	t.Run("E-mpar-19", func(t *testing.T) {
		s := esdkM2Serve(t, func(r *http.Request, _ []byte, _ int) (int, string, map[string]string) {
			if strings.HasSuffix(r.URL.Path, "report.pdf") {
				return 200, "%PDF-1.7\n", map[string]string{"Content-Type": "application/pdf"}
			}
			return 200, `[]`, nil
		})
		c := esdkM2Client(t, s, nil)
		if _, err := c.GetSignOffs(context.Background(), 42, &AccountRouteOptions{AsOwner: true}); err != nil {
			t.Fatal(err)
		}
		var pdf bytes.Buffer
		if err := c.DownloadAuditPDFWithOptions(context.Background(), 42, "comprehensive", AuditPDFOptions{AiOutputText: "the answer"}, &pdf); err != nil {
			t.Fatal(err)
		}
		sent := s.sent()
		if sent[0].Method+" "+sent[0].Path != "GET /account/runs/42/signoffs" || sent[1].Method+" "+sent[1].Path != "POST /runs/42/report.pdf" {
			t.Fatalf("sent %+v", sent)
		}
	})
}

func TestCaseE_Mpar22_AFailedAnswerCheckReturnsNoSecret(t *testing.T) {
	t.Run("E-mpar-22", func(t *testing.T) {
		s := esdkM2Fixed(t, 200, `{"ok":true,"id":40,"secret":"s","allowed_tools":["get_record"]}`)
		got, err := esdkM2Client(t, s, nil).CreateAccountKey(context.Background(), &CreateAccountKeyRequest{Name: "agent", AllowedTools: []string{"verify_record"}})
		if err == nil || got != nil {
			t.Fatalf("got %+v, %v", got, err)
		}
		w := esdkM2Fixed(t, 200, `{"ok":true,"id":3,"secret":"whsec"}`)
		hook, hookErr := esdkM2Client(t, w, esdkM2Seed).CreateWebhook(context.Background(), "https://hooks.example.com/v", nil, &OwnerChangeOptions{AccountID: esdkM2Account})
		if hookErr == nil || hook != nil {
			t.Fatalf("got %+v, %v", hook, hookErr)
		}
	})
}
