package verdifax

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
)

// AuthError is returned on HTTP 401 (missing or invalid API key).
type AuthError struct {
	Status  int
	Message string

	body string
}

// Body returns the response body exactly as the server sent it.
func (e *AuthError) Body() string { return e.body }

func (e *AuthError) Error() string {
	return fmt.Sprintf("verdifax: auth error (HTTP %d): %s", e.Status, e.Message)
}

// NotFoundError is returned on HTTP 404. Path is the endpoint
// that 404'd; Message is read from the body as APIError's is.
type NotFoundError struct {
	Path    string
	Message string

	body string
}

// Body returns the response body exactly as the server sent it.
func (e *NotFoundError) Body() string { return e.body }

func (e *NotFoundError) Error() string {
	return fmt.Sprintf("verdifax: not found at %s: %s", e.Path, e.Message)
}

// APIError is returned on every other non-2xx response. Status
// carries the HTTP code; Path is the endpoint that errored;
// Message is the body's "error", then "message", then "detail" text
// when the body is JSON with one of them, or else the raw response body.
// Body returns the whole body, so a caller can read fields such as
// error_code. ErrorStage is the body's error_stage, the stage that
// refused or halted a run on a 422. RecordHash is the
// receipt hash of a refused or halted run, when the body carries one.
// SignedRequest is the exact text the client signed for this call, on a
// signed Execute, Attest or VerifyDeterminism. Keep it for
// verdifax-verify --request. It holds the request, so Error leaves it
// out.
type APIError struct {
	Status        int
	Path          string
	Message       string
	RecordHash    Hex64
	SignedRequest string
	// AivpTraceText is the text the AI review checked, on a run its review
	// halted: Verdifax returns it once, and the halt receipt seals its hash.
	AivpTraceText string
	// ErrorStage is the body's error_stage, such as PEPG, on a stage
	// refusal or halt (HTTP 422); empty when the body names none.
	ErrorStage string

	// body is the response body, for an answer a method reads further,
	// such as a sign-off refused during a stop (SignOffRefusedError).
	body string
}

// Body returns the response body exactly as the server sent it.
func (e *APIError) Body() string { return e.body }

// sealedReceiptKeys are the sealed receipts a refused or halted run's 422
// carries, one per body. A failed run's 422 carries none of them.
var sealedReceiptKeys = []string{
	"deny_receipt",
	"ccv_halt_receipt",
	"macc_halt_receipt",
	"aivp_t4_halt_receipt",
	"attestation_gap_receipt",
}

// SealedReceipt returns the name of the sealed receipt in the error body,
// such as "deny_receipt" or "aivp_t4_halt_receipt", when it holds exactly
// one. It returns "" for a failed run, whose answer carries no deny, halt
// or attestation-gap receipt, and for a body that is not a JSON object.
func (e *APIError) SealedReceipt() string {
	var fields map[string]json.RawMessage
	if json.Unmarshal([]byte(e.body), &fields) != nil {
		return ""
	}
	found := ""
	for _, key := range sealedReceiptKeys {
		value := bytes.TrimSpace(fields[key])
		if len(value) == 0 || value[0] != '{' {
			continue
		}
		if found != "" {
			return ""
		}
		found = key
	}
	return found
}

func (e *APIError) Error() string {
	return fmt.Sprintf("verdifax: API error at %s (HTTP %d): %s", e.Path, e.Status, e.Message)
}

// ValidationError is returned when the SDK refuses an input before it
// sends anything or builds a value: a malformed hash, a missing field, an
// argument out of range. Fix the input; never retry it. Find it with
// errors.As. Its text is the message the check gives.
type ValidationError struct {
	err error
}

func (e *ValidationError) Error() string { return e.err.Error() }

// Unwrap returns the error the check wrapped, if any.
func (e *ValidationError) Unwrap() error { return errors.Unwrap(e.err) }

// invalid returns a ValidationError with this message.
func invalid(message string) error { return &ValidationError{err: errors.New(message)} }

// invalidf returns a ValidationError formatted as fmt.Errorf formats it.
func invalidf(format string, args ...any) error {
	return &ValidationError{err: fmt.Errorf(format, args...)}
}
