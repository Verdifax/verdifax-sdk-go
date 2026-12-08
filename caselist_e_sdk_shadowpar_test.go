package verdifax

// Case list group e_sdk, part shadowpar: SDK transport parity rows, Go side.
// Each test is named after its case ID. Servers are httptest servers on
// 127.0.0.1; nothing leaves this machine.

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"reflect"
	"sync"
	"testing"
	"time"
)

type esdkSpSeen struct {
	mu   sync.Mutex
	reqs []*http.Request
}

func (s *esdkSpSeen) add(r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.reqs = append(s.reqs, r.Clone(context.Background()))
}

func (s *esdkSpSeen) list() []*http.Request {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]*http.Request(nil), s.reqs...)
}

func esdkSpServer(t *testing.T, handler func(i int, w http.ResponseWriter, r *http.Request)) (*httptest.Server, *esdkSpSeen) {
	t.Helper()
	seen := &esdkSpSeen{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen.add(r)
		handler(len(seen.list())-1, w, r)
	}))
	t.Cleanup(srv.Close)
	return srv, seen
}

func esdkSpJSON(w http.ResponseWriter, status int, body string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write([]byte(body))
}

func esdkSpClient(t *testing.T, cfg Config) *Client {
	t.Helper()
	c, err := NewClient(cfg)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	return c
}

// E-par-01
func TestCaseE_Par01_SpEveryTrailingSlashRemoved(t *testing.T) {
	t.Run("E-par-01", func(t *testing.T) {
		srv, seen := esdkSpServer(t, func(i int, w http.ResponseWriter, r *http.Request) { esdkSpJSON(w, 200, `{"status":"ok"}`) })
		for _, tail := range []string{"/", "//", "////"} {
			c := esdkSpClient(t, Config{BaseURL: srv.URL + tail})
			if _, err := c.Health(context.Background()); err != nil {
				t.Fatalf("E-par-01: %v", err)
			}
		}
		for _, r := range seen.list() {
			if r.URL.Path != "/health" {
				t.Fatalf("E-par-01: path %q, want /health", r.URL.Path)
			}
		}
	})
}

// E-par-02
func TestCaseE_Par02_SpPathPrefixKept(t *testing.T) {
	t.Run("E-par-02", func(t *testing.T) {
		srv, seen := esdkSpServer(t, func(i int, w http.ResponseWriter, r *http.Request) { esdkSpJSON(w, 200, `{"status":"ok"}`) })
		c := esdkSpClient(t, Config{BaseURL: srv.URL + "/verdifax/", APIKey: "k"})
		_, _ = c.Health(context.Background())
		_, _ = c.GetRun(context.Background(), 7)
		got := seen.list()
		if len(got) != 2 || got[0].URL.Path != "/verdifax/health" || got[1].URL.Path != "/verdifax/runs/7" {
			t.Fatalf("E-par-02: paths %v", []string{got[0].URL.Path, got[len(got)-1].URL.Path})
		}
	})
}

// E-par-03
func TestCaseE_Par03_SpEmptyBaseURLIsTheDefault(t *testing.T) {
	t.Run("E-par-03", func(t *testing.T) {
		c := esdkSpClient(t, Config{BaseURL: ""})
		if c.baseURL != DefaultBaseURL {
			t.Fatalf("E-par-03: baseURL %q, want %q", c.baseURL, DefaultBaseURL)
		}
	})
}

// E-par-05
func TestCaseE_Par05_SpExplicitEmptyKeySendsNoKey(t *testing.T) {
	t.Run("E-par-05", func(t *testing.T) {
		t.Setenv("VERDIFAX_API_KEY", "env-key")
		srv, seen := esdkSpServer(t, func(i int, w http.ResponseWriter, r *http.Request) { esdkSpJSON(w, 200, `{"status":"ok"}`) })
		c := esdkSpClient(t, Config{BaseURL: srv.URL, APIKey: ""})
		if _, err := c.Health(context.Background()); err != nil {
			t.Fatal(err)
		}
		if v := seen.list()[0].Header.Get(HeaderAPIKey); v != "" {
			t.Fatalf("E-par-05: key %q sent", v)
		}
	})
}

// E-par-06
func TestCaseE_Par06_SpNoKeyRefusedBeforeSending(t *testing.T) {
	t.Run("E-par-06", func(t *testing.T) {
		srv, seen := esdkSpServer(t, func(i int, w http.ResponseWriter, r *http.Request) { esdkSpJSON(w, 401, `{"error":"missing key"}`) })
		c := esdkSpClient(t, Config{BaseURL: srv.URL})
		if _, err := c.GetRun(context.Background(), 7); !errors.Is(err, ErrAPIKeyRequired) {
			t.Fatalf("E-par-06: err %v, want ErrAPIKeyRequired", err)
		}
		if n := len(seen.list()); n != 0 {
			t.Fatalf("E-par-06: %d requests reached the server", n)
		}
	})
}

// E-par-09 (SUSPECT; regression test case_k_test.go:TestCaseE_Par09_NegativeRetryBaseDelayRefused)
func TestCaseE_Par09_SpNegativeRetryBaseDelayRefused(t *testing.T) {
	t.Run("E-par-09", func(t *testing.T) {
		for _, d := range []time.Duration{-time.Second, -1} {
			if c, err := NewClient(Config{RetryBaseDelay: d}); err == nil || c != nil {
				t.Fatalf("E-par-09: RetryBaseDelay %v accepted", d)
			}
		}
	})
}

// E-par-10
func TestCaseE_Par10_SpMaxRetriesIsAWholeNumberType(t *testing.T) {
	t.Run("E-par-10", func(t *testing.T) {
		// Go refuses 1.5 at compile time: the field's type is an int.
		f, ok := reflect.TypeOf(Config{}).FieldByName("MaxRetries")
		if !ok || f.Type.Kind() != reflect.Int {
			t.Fatalf("E-par-10: Config.MaxRetries kind %v", f.Type.Kind())
		}
	})
}

// E-par-11
func TestCaseE_Par11_SpTimeoutZeroMeansTheDefault(t *testing.T) {
	t.Run("E-par-11", func(t *testing.T) {
		srv, _ := esdkSpServer(t, func(i int, w http.ResponseWriter, r *http.Request) {
			time.Sleep(20 * time.Millisecond)
			esdkSpJSON(w, 200, `{"status":"ok"}`)
		})
		c := esdkSpClient(t, Config{BaseURL: srv.URL, Timeout: 0})
		if c.httpClient.Timeout != DefaultTimeout {
			t.Fatalf("E-par-11: timeout %v, want %v", c.httpClient.Timeout, DefaultTimeout)
		}
		if _, err := c.Health(context.Background()); err != nil {
			t.Fatalf("E-par-11: %v", err)
		}
	})
}

// E-par-13
func TestCaseE_Par13_SpEnvNumbersWithTrailingTextRefused(t *testing.T) {
	cases := []struct{ name, value string }{
		{"VERDIFAX_TIMEOUT_MS", "5000ms"},
		{"VERDIFAX_TIMEOUT_MS", "1.5"},
		{"VERDIFAX_MAX_RETRIES", "1.5"},
		{"VERDIFAX_MAX_RETRIES", "3x"},
	}
	t.Run("E-par-13", func(t *testing.T) {
		for _, tc := range cases {
			t.Setenv("VERDIFAX_TIMEOUT_MS", "")
			t.Setenv("VERDIFAX_MAX_RETRIES", "")
			t.Setenv(tc.name, tc.value)
			if c, err := FromEnv(); err == nil {
				t.Fatalf("E-par-13: %s=%q accepted (client %v)", tc.name, tc.value, c != nil)
			}
		}
	})
}

// E-par-16
func TestCaseE_Par16_SpAuthAndNotFoundTypes(t *testing.T) {
	t.Run("E-par-16", func(t *testing.T) {
		for _, status := range []int{401, 404} {
			srv, _ := esdkSpServer(t, func(i int, w http.ResponseWriter, r *http.Request) { esdkSpJSON(w, status, `{"error":"e"}`) })
			c := esdkSpClient(t, Config{BaseURL: srv.URL, APIKey: "k"})
			_, err := c.GetRun(context.Background(), 7)
			var auth *AuthError
			var nf *NotFoundError
			if status == 401 && !errors.As(err, &auth) {
				t.Fatalf("E-par-16: 401 gave %T", err)
			}
			if status == 404 && !errors.As(err, &nf) {
				t.Fatalf("E-par-16: 404 gave %T", err)
			}
		}
	})
}

// E-par-19
func TestCaseE_Par19_SpEmptyUserAgentSendsDefault(t *testing.T) {
	t.Run("E-par-19", func(t *testing.T) {
		srv, seen := esdkSpServer(t, func(i int, w http.ResponseWriter, r *http.Request) { esdkSpJSON(w, 200, `{"status":"ok"}`) })
		c := esdkSpClient(t, Config{BaseURL: srv.URL, UserAgent: ""})
		if _, err := c.Health(context.Background()); err != nil {
			t.Fatal(err)
		}
		if ua := seen.list()[0].Header.Get("User-Agent"); ua != UserAgent {
			t.Fatalf("E-par-19: User-Agent %q, want %q", ua, UserAgent)
		}
	})
}

// E-par-20
func TestCaseE_Par20_SpAuditPDFGoesThroughTheRetriedGet(t *testing.T) {
	t.Run("E-par-20", func(t *testing.T) {
		srv, seen := esdkSpServer(t, func(i int, w http.ResponseWriter, r *http.Request) {
			if i == 0 {
				esdkSpJSON(w, 503, `{"error":"busy"}`)
				return
			}
			w.Header().Set("Content-Type", "application/pdf")
			_, _ = w.Write([]byte("%PDF-1.7 test"))
		})
		c := esdkSpClient(t, Config{BaseURL: srv.URL, APIKey: "k", RetryBaseDelay: time.Nanosecond})
		var buf bytes.Buffer
		if err := c.DownloadAuditPDF(context.Background(), 7, "", &buf); err != nil {
			t.Fatalf("E-par-20: %v", err)
		}
		if buf.String() != "%PDF-1.7 test" || len(seen.list()) != 2 {
			t.Fatalf("E-par-20: body %q after %d requests", buf.String(), len(seen.list()))
		}
	})
}

// E-par-23
func TestCaseE_Par23_SpLargeIDSentInFull(t *testing.T) {
	t.Run("E-par-23", func(t *testing.T) {
		srv, seen := esdkSpServer(t, func(i int, w http.ResponseWriter, r *http.Request) { esdkSpJSON(w, 404, `{"error":"no"}`) })
		c := esdkSpClient(t, Config{BaseURL: srv.URL, APIKey: "k"})
		big := int64(1)<<60 + 1
		_, _ = c.GetRun(context.Background(), big)
		if got := seen.list()[0].URL.Path; got != "/runs/1152921504606846977" {
			t.Fatalf("E-par-23: path %q", got)
		}
	})
}
