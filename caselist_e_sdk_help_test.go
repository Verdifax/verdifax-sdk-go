package verdifax

// Case list group E, SDK helpers part (December 8, 2026). Each test is named
// after its case ID in business-records/case-list/E-sdks-connector-cli.md and
// checks that row's right answer against the working tree. Servers are
// httptest servers on 127.0.0.1. Rows fixed since are in
// caselist_e_sdk_fixed_test.go. Every top-level name here starts with
// esdkHp or TestCaseE_.

import (
	"context"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"
)

const (
	esdkHpProgram  = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	esdkHpRecord   = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	esdkHpSignedAt = "2026-12-08T00:00:00Z"
	esdkHpNonce    = "00000000000000000000000000000000"
	esdkHpNow      = int64(1765000000)
)

var esdkHpSecret = "whsec_" + base64.StdEncoding.EncodeToString([]byte(strings.Repeat("k", 32)))

func esdkHpSHA(data string) string {
	sum := sha256.Sum256([]byte(data))
	return hex.EncodeToString(sum[:])
}

func esdkHpSigner(t *testing.T) (*requestSigner, ed25519.PublicKey) {
	t.Helper()
	signer, err := newRequestSigner(SigningKey(make([]byte, 32)))
	if err != nil {
		t.Fatal(err)
	}
	return signer, signer.key.Public().(ed25519.PublicKey)
}

func esdkHpDelivery(stamp, id, body string) http.Header {
	key, _ := base64.StdEncoding.DecodeString(strings.TrimPrefix(esdkHpSecret, "whsec_"))
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(id + "." + stamp + "." + body))
	h := http.Header{}
	h.Set("webhook-id", id)
	h.Set("webhook-timestamp", stamp)
	h.Set("webhook-signature", "v1,"+base64.StdEncoding.EncodeToString(mac.Sum(nil)))
	return h
}

// esdkHpFeed serves pages in turn (the last one again once they run out)
// and records each request's query.
func esdkHpFeed(t *testing.T, pages ...string) (*Client, *[]string) {
	t.Helper()
	var mu sync.Mutex
	var seen []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seen = append(seen, r.URL.RawQuery)
		page := pages[min(len(seen), len(pages))-1]
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(page))
	}))
	t.Cleanup(server.Close)
	c, err := NewClient(Config{BaseURL: server.URL, APIKey: "k", RetryBaseDelay: time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	return c, &seen
}

// E-sign-05
func TestCaseE_sign05_V1AndV2DifferAndNeverCrossVerify(t *testing.T) {
	t.Run("E-sign-05", func(t *testing.T) {
		signer, public := esdkHpSigner(t)
		req := &ExecuteRequest{Payload: "hello", ProgramID: esdkHpProgram, RouteID: "r", RegistryRecordHash: esdkHpRecord}
		v1 := signer.signAt(req, esdkHpSignedAt, esdkHpNonce)
		env, err := signer.signTextAt(req, esdkHpSignedAt, esdkHpNonce)
		if err != nil {
			t.Fatal(err)
		}
		pre1 := RequestSignaturePreimage(esdkHpSHA("hello"), esdkHpProgram, "r", esdkHpRecord, esdkHpSignedAt, esdkHpNonce)
		pre2 := requestSignaturePreimageV2(esdkHpSHA(env.SignedRequest), esdkHpSHA("hello"), esdkHpProgram, "r", esdkHpRecord, "", nil, esdkHpSignedAt, esdkHpNonce)
		if string(pre1) == string(pre2) || strings.SplitN(string(pre1), "\x00", 2)[0] == strings.SplitN(string(pre2), "\x00", 2)[0] {
			t.Fatal("v1 and v2 preimages do not differ by their version tag")
		}
		s1, _ := base64.StdEncoding.DecodeString(v1.Signature)
		s2, _ := base64.StdEncoding.DecodeString(env.RequestSignature.Signature)
		if !ed25519.Verify(public, pre1, s1) || ed25519.Verify(public, pre2, s1) {
			t.Fatal("v1 signature verified under the wrong form")
		}
		if !ed25519.Verify(public, pre2, s2) || ed25519.Verify(public, pre1, s2) {
			t.Fatal("v2 signature verified under the wrong form")
		}
	})
}

// E-sign-07: since the E-hpar-19 fix, Go signs <, > and & as the raw
// characters, as Python and Node do, and still signs exactly what it sends.
func TestCaseE_sign07_GoSignsTheRawTextItSends(t *testing.T) {
	t.Run("E-sign-07", func(t *testing.T) {
		signer, public := esdkHpSigner(t)
		req := &ExecuteRequest{Payload: "<a>&", ProgramID: esdkHpProgram, RouteID: "r", RegistryRecordHash: esdkHpRecord}
		env, err := signer.signTextAt(req, esdkHpSignedAt, esdkHpNonce)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(env.SignedRequest, `"payload":"<a>&"`) {
			t.Fatalf("Go does not sign the raw characters: %s", env.SignedRequest)
		}
		pre := requestSignaturePreimageV2(esdkHpSHA(env.SignedRequest), esdkHpSHA("<a>&"), esdkHpProgram, "r", esdkHpRecord, "", nil, esdkHpSignedAt, esdkHpNonce)
		sig, _ := base64.StdEncoding.DecodeString(env.RequestSignature.Signature)
		if !ed25519.Verify(public, pre, sig) {
			t.Fatal("the signature does not cover the exact text sent")
		}
	})
}

// E-pre-10
func TestCaseE_pre10_ApproverKeyProofRefusesAWrongLength(t *testing.T) {
	t.Run("E-pre-10", func(t *testing.T) {
		for _, n := range []int{0, 1, 31, 33, 63, 65} {
			if _, _, err := ApproverKeyProof(SigningKey(make([]byte, n))); err == nil && n != 0 {
				t.Fatalf("length %d accepted", n)
			}
		}
		if _, _, err := ApproverKeyProof(SigningKey(make([]byte, 32))); err != nil {
			t.Fatal(err)
		}
	})
}

// E-wv-02
func TestCaseE_wv02_UnsortedOrRepeatedKindsGiveTheSortedValue(t *testing.T) {
	t.Run("E-wv-02", func(t *testing.T) {
		url := "https://é.example/hook?token=x"
		digest := esdkHpSHA(url)
		sorted := WebhookValue(url, []string{"run.refused", "run.sealed", "run.sealed"})
		if got := WebhookValue(url, []string{"run.sealed", "run.refused", "run.sealed"}); got != sorted {
			t.Fatalf("%s != %s", got, sorted)
		}
		if sorted != "sha256="+digest+" kinds=run.refused,run.sealed,run.sealed" {
			t.Fatal(sorted)
		}
		if got := WebhookValue(url, []string{"b", "B", "a"}); got != "sha256="+digest+" kinds=B,a,b" {
			t.Fatal(got)
		}
	})
}

// E-s0-08
func TestCaseE_s008_DotsPipesAndUnicodeHashedAsGiven(t *testing.T) {
	t.Run("E-s0-08", func(t *testing.T) {
		env, seq := "env.1|é", "seq|2.中"
		got, err := DSEDispatchHash(env, seq, esdkHpProgram, esdkHpRecord)
		if err != nil || got != esdkHpSHA("dse.tcu.dispatch.v1."+env+"."+seq+"."+esdkHpProgram+"."+esdkHpRecord) {
			t.Fatalf("%s %v", got, err)
		}
		dcae, err := DCAEClosureHash(esdkHpProgram, esdkHpProgram, env, esdkHpProgram, "S")
		if err != nil || dcae != esdkHpSHA(strings.Join([]string{"verdifax.dcae.v1", esdkHpProgram, esdkHpProgram, env, esdkHpProgram, "S"}, "|")) {
			t.Fatalf("%s %v", dcae, err)
		}
	})
}

// E-hash-05
func TestCaseE_hash05_UnicodeOrLongKindHashedAsUTF8(t *testing.T) {
	t.Run("E-hash-05", func(t *testing.T) {
		for _, kind := range []string{"run.été中\U0001f600", strings.Repeat("k", 100000)} {
			want := esdkHpSHA(strings.Join([]string{"verdifax.signal.v1", kind, strings.Repeat("e", 64), "account-1", "3", strings.Repeat("0", 64)}, "\x00"))
			if got := SignalEventHash(kind, strings.Repeat("e", 64), "account-1", 3, strings.Repeat("0", 64)); got != want {
				t.Fatal(got)
			}
		}
	})
}

// E-feed-10
// E-hpar-12
func TestCaseE_feed10_EmptyAfterEventHashIsReadAsNone(t *testing.T) {
	for _, id := range []string{"E-feed-10", "E-hpar-12"} {
		t.Run(id, func(t *testing.T) {
			head := `{"format":"verdifax.feed-head.v1","account":"account-7","sequence":3,"head_hash":"` + strings.Repeat("f", 64) + `","head_statement_hash":"` + strings.Repeat("1", 64) + `","stated_at":"` + esdkHpSignedAt + `"}`
			c, seen := esdkHpFeed(t,
				`{"events":[],"next_after":3,"newest":3,"head":`+head+`}`,
				`{"events":[{"id":"account-7/4","data":{"kind":"run.refused","sequence":4,"event_hash":"`+strings.Repeat("f", 64)+`","entry":{}}}],"next_after":4,"newest":4}`)
			var heads int
			var got int64
			err := c.FollowSignals(context.Background(), 3, &FollowSignalsOptions{Wait: time.Second, AfterEventHash: "", OnHead: func(*FeedHead) { heads++ }}, func(e SignalEvent) error {
				got = e.Data.Sequence
				return ErrStopFollowing
			})
			if err != nil || got != 4 || heads != 0 {
				t.Fatalf("err=%v got=%d heads=%d", err, got, heads)
			}
			if (*seen)[0] != "after=3&wait=1" {
				t.Fatal((*seen)[0])
			}
		})
	}
}

// E-rif-14
// E-rif-16
func TestCaseE_rif14_16_HistoryNotAListOrNotJSONIsRefused(t *testing.T) {
	raw, err := os.ReadFile("testdata/sdk-rule-in-force-vector.json")
	if err != nil {
		t.Fatal(err)
	}
	var vector struct {
		Cases []struct {
			Document json.RawMessage `json:"document"`
		} `json:"cases"`
	}
	if err := json.Unmarshal(raw, &vector); err != nil {
		t.Fatal(err)
	}
	doc := vector.Cases[0].Document
	t.Run("E-rif-14", func(t *testing.T) {
		for _, history := range []string{`5`, `{"a":1}`, `"5"`} {
			if _, err := RuleInForce(doc, []byte(history)); err == nil || !strings.Contains(err.Error(), "JSON list") {
				t.Fatalf("%s: err = %v", history, err)
			}
		}
	})
	t.Run("E-rif-16", func(t *testing.T) {
		if _, err := RuleInForce(doc, []byte(`{bad`)); err == nil || !strings.HasPrefix(err.Error(), "verdifax:") {
			t.Fatalf("err = %v", err)
		}
	})
}

// E-stop-05
// E-stop-06
func TestCaseE_stop05_06_ScopeDefaultAndReasonUTF8(t *testing.T) {
	t.Run("E-stop-05", func(t *testing.T) {
		got, err := AccountStopSubject(StopActionStop, 7, "", "", 0, "")
		if err != nil || got != "stop key=7 signoffs=accept webhooks=continue reason_sha256=" {
			t.Fatalf("%q %v", got, err)
		}
	})
	t.Run("E-stop-06", func(t *testing.T) {
		if _, err := AccountStopSubject(StopActionStop, 7, "", "", 0, "bad \xff\xfe"); err == nil || !strings.Contains(err.Error(), "UTF-8") {
			t.Fatalf("err = %v", err)
		}
	})
}

// E-hmac-04
func TestCaseE_hmac04_NonASCIIHashedAsUTF8(t *testing.T) {
	t.Run("E-hmac-04", func(t *testing.T) {
		key := []byte(strings.Repeat("k", 32))
		mac := hmac.New(sha256.New, key)
		mac.Write([]byte("é中"))
		got, err := HMACSHA256Reference(key, "é中")
		if err != nil || got != "hmac-sha256:"+hex.EncodeToString(mac.Sum(nil)) {
			t.Fatalf("%s %v", got, err)
		}
	})
}

// E-hpar-23
func TestCaseE_hpar23_SeedsInByteOrder(t *testing.T) {
	t.Run("E-hpar-23", func(t *testing.T) {
		ctx := CaptureEnvironment(&CaptureOptions{SkipDependencies: true, SkipGit: true, SkipContainer: true,
			DeclaredSeeds: map[string]string{"b": "1", "é": "4", "B": "2", "a": "3"}})
		want := []string{"B=2", "a=3", "b=1", "é=4"}
		if strings.Join(ctx.RandomSeeds, ",") != strings.Join(want, ",") {
			t.Fatal(ctx.RandomSeeds)
		}
	})
}

// E-hpar-02
func TestCaseE_hpar02_GoPolicyActivationRefusals(t *testing.T) {
	t.Run("E-hpar-02", func(t *testing.T) {
		key := SigningKey(make([]byte, 32))
		if _, err := PolicyActivationApproval(key, "api-key-7", "zz", strings.Repeat("0", 64), nil); err == nil {
			t.Fatal("bad document hash accepted")
		}
		if _, err := PolicyActivationApproval(key, "", strings.Repeat("a", 64), strings.Repeat("0", 64), nil); err == nil {
			t.Fatal("empty chain_id accepted")
		}
	})
}

// E-hpar-15 (the part that holds): a signoff.recorded event with an entry
// that names no run is passed over.
func TestCaseE_hpar15_GoSkipsASignOffNamingNoRun(t *testing.T) {
	t.Run("E-hpar-15", func(t *testing.T) {
		events := []SignalEvent{
			{ID: "1", Data: SignalData{Kind: SignalRunSealed, Entry: json.RawMessage(`{"run_id":5,"signoff_required":true}`)}},
			{ID: "2", Data: SignalData{Kind: SignalSignOffRecorded, Entry: json.RawMessage(`{}`)}},
		}
		got, err := PendingSignOffs(events)
		if err != nil || len(got) != 1 || got[0] != 5 {
			t.Fatalf("%v %v", got, err)
		}
	})
}
