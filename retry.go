package verdifax

import (
	"bytes"
	"errors"
	"io"
	"math/rand/v2"
	"net/http"
	"strings"
	"time"
)

// retryTransport wraps an http.RoundTripper with bounded
// exponential-backoff retries on idempotent GET requests that fail
// with a transient error (network failure, 502, 503, 504, or 429).
//
// Non-idempotent methods (POST, PUT, DELETE) are passed through
// unchanged. Replaying a POST is rarely safe (most Verdifax POSTs
// are state-changing, /execute creates a sealed run, /admin/erase
// destroys a DEK), so the SDK refuses to retry them.
//
// The retry decision considers:
//
//   - Network errors (transport returned a non-nil error)
//   - HTTP 502 / 503 / 504 (gateway-class transient failures)
//   - HTTP 429 (rate-limited), honored alongside the orchestrator's
//     rate-limit budget; the SDK retries instead of crashing the
//     caller's flow
//
// A retryable answer with a Retry-After header of whole seconds N is
// never retried before N seconds: when N is more than
// MaxRetryAfterSeconds, or the wait would pass the request's context
// deadline, that answer is returned at once; otherwise the next try
// waits the longer of the backoff and N seconds.
//
// When every try is spent on a retryable status, the last answer is
// returned, so the caller gets its *APIError with the status and the
// server's message.
//
// 4xx errors other than 429 are returned to the caller without
// retry (they're application-level and won't resolve by waiting).
type retryTransport struct {
	next       http.RoundTripper
	maxRetries int
	baseDelay  time.Duration
}

// RoundTrip implements http.RoundTripper.
func (t *retryTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	// Refuse to retry non-idempotent methods.
	if !isRetryableMethod(req.Method) {
		return t.next.RoundTrip(req)
	}

	// Buffer the request body so we can replay it on retry. For GETs
	// (the common case) this is a no-op because GET has no body.
	body, err := captureBody(req)
	if err != nil {
		return nil, err
	}

	var lastErr error
	wait := time.Duration(0)
	for attempt := 0; attempt <= t.maxRetries; attempt++ {
		if attempt > 0 {
			// Exponential backoff with full jitter:
			//   sleep = rand_between(0, baseDelay * 2^(attempt-1))
			// at least the answer's Retry-After, bounded by the
			// request's context deadline (if set).
			max := t.baseDelay * (1 << uint(attempt-1))
			sleep := time.Duration(rand.Int64N(int64(max + 1)))
			if wait > sleep {
				sleep = wait
			}
			if !sleepWithContext(req, sleep) {
				return nil, req.Context().Err()
			}
		}

		// Reset the body for retries (transports may have consumed
		// the original ReadCloser).
		if body != nil {
			req.Body = io.NopCloser(bytes.NewReader(body))
		}

		resp, roundTripErr := t.next.RoundTrip(req)
		if roundTripErr == nil && !shouldRetry(resp.StatusCode) {
			return resp, nil
		}
		if roundTripErr == nil {
			// The last try's answer goes back to the caller as it is,
			// and so does one whose Retry-After is not waited out.
			retryAfter, hasRetryAfter := parseRetryAfter(resp.Header.Get("Retry-After"))
			if attempt == t.maxRetries || (hasRetryAfter && !retryAfterFits(req, retryAfter)) {
				return resp, nil
			}
			wait = retryAfter
		} else {
			wait = 0
		}

		// Drain + close any partial response so the underlying
		// connection can be reused by the next attempt.
		if resp != nil {
			_, _ = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
		}
		lastErr = roundTripErr
	}

	if lastErr != nil {
		return nil, lastErr
	}
	return nil, errors.New("verdifax: retry budget exhausted")
}

// MaxRetryAfterSeconds is the longest Retry-After the retry transport
// waits out. A longer one, such as a daily quota's, returns the answer
// at once instead of holding the call.
const MaxRetryAfterSeconds = 60

// parseRetryAfter reads a Retry-After header of whole seconds. Any
// other form (missing, an HTTP date, other text) reports false, and the
// normal backoff applies.
func parseRetryAfter(value string) (time.Duration, bool) {
	if value == "" {
		return 0, false
	}
	seconds := int64(0)
	for _, digit := range value {
		if digit < '0' || digit > '9' {
			return 0, false
		}
		// Past a year the exact value no longer matters: it is far over
		// MaxRetryAfterSeconds, and stopping here cannot overflow.
		if seconds < 86400*365 {
			seconds = seconds*10 + int64(digit-'0')
		}
	}
	return time.Duration(seconds) * time.Second, true
}

// retryAfterFits reports whether a Retry-After wait is waited out: at
// most MaxRetryAfterSeconds, and ending before the request's context
// deadline, if it has one.
func retryAfterFits(req *http.Request, wait time.Duration) bool {
	if wait > MaxRetryAfterSeconds*time.Second {
		return false
	}
	if deadline, hasDeadline := req.Context().Deadline(); hasDeadline && time.Now().Add(wait).After(deadline) {
		return false
	}
	return true
}

// isRetryableMethod returns true for HTTP methods the SDK is
// willing to replay. GET, HEAD, OPTIONS are always safe; the others
// are state-changing and replay is the caller's responsibility.
func isRetryableMethod(method string) bool {
	switch strings.ToUpper(method) {
	case http.MethodGet, http.MethodHead, http.MethodOptions:
		return true
	}
	return false
}

// shouldRetry returns true when an HTTP response indicates a
// transient failure worth retrying.
func shouldRetry(status int) bool {
	switch status {
	case http.StatusBadGateway, http.StatusServiceUnavailable,
		http.StatusGatewayTimeout, http.StatusTooManyRequests:
		return true
	}
	return false
}

// captureBody reads and returns the request body so it can be
// replayed on retries. Returns (nil, nil) when the request has no
// body. Mutates req.Body to a no-op reader to preserve the original
// stream's contract.
func captureBody(req *http.Request) ([]byte, error) {
	if req.Body == nil || req.Body == http.NoBody {
		return nil, nil
	}
	buf, err := io.ReadAll(req.Body)
	if err != nil {
		return nil, err
	}
	req.Body = io.NopCloser(bytes.NewReader(buf))
	return buf, nil
}

// sleepWithContext sleeps for d unless the request's context
// is canceled first. Returns true if the sleep completed normally;
// false if the context canceled.
func sleepWithContext(req *http.Request, d time.Duration) bool {
	if d <= 0 {
		return true
	}
	ctx := req.Context()
	if ctx == nil {
		time.Sleep(d)
		return true
	}
	select {
	case <-time.After(d):
		return true
	case <-ctx.Done():
		return false
	}
}
