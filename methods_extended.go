package verdifax

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"strconv"
	"strings"
)

// ── Higher-level convenience wrappers ───────────────────────────

// AttestRequest is the friendly shape for Attest. Mirrors the
// Python SDK's `attest()` signature so polyglot teams have parity.
//
// Either Payload or PayloadText must be set, not both. ProgramID,
// RouteID, and RegistryRecordHash are required.
type AttestRequest struct {
	// Payload is raw bytes that get base64-encoded internally
	// before posting. Use this for binary inputs (model
	// activation tensors, CBOR blobs, etc.).
	Payload []byte

	// PayloadText is the plain-text variant. The SDK forwards it
	// as-is. Use this for prompts, chat messages, JSON strings.
	PayloadText string

	ProgramID          Hex64
	RouteID            string
	RegistryRecordHash Hex64

	// AIOutputText, when non-empty, opts the request into the
	// AIVP governance pipeline.
	AIOutputText string

	// AttestedContext carries caller-attested actor + decision
	// metadata, surfaced in the audit bundle. The server defines its
	// fields, as described on ExecuteRequest, and refuses any other.
	AttestedContext map[string]any

	// ReproducibilityContext is the runtime the caller declares for
	// this run. Build it with CaptureEnvironment.
	ReproducibilityContext *ReproducibilityContext

	// The four caller-supplied blocks described on ExecuteRequest.
	RequestSubstance      map[string]any
	AuthorizationChain    map[string]any
	RegulatoryScaffolding map[string]any
	CausalGraph           map[string]any

	// Job places this run in a job. Job.Step fills it in for you.
	Job *JobLink

	// PolicyContext and ExpectedPolicyHash are described on
	// ExecuteRequest.
	PolicyContext      *PolicyContext
	ExpectedPolicyHash Hex64
}

// Attest is the high-level convenience wrapper around Execute.
// Handles base64 encoding for byte payloads, applies basic input
// validation, and returns the same ExecuteResponse the API surface
// emits. Recommended for app-level code; use Execute directly when
// you've already built the canonical request shape.
func (c *Client) Attest(ctx context.Context, req *AttestRequest) (*ExecuteResponse, error) {
	if req == nil {
		return nil, invalidf("verdifax: AttestRequest is required")
	}
	if len(req.Payload) > 0 && req.PayloadText != "" {
		return nil, invalidf("verdifax: Attest accepts Payload OR PayloadText, not both")
	}
	if len(req.Payload) == 0 && req.PayloadText == "" {
		return nil, invalidf("verdifax: Attest needs Payload or PayloadText")
	}
	if err := ValidateHex64(req.ProgramID, "program_id"); err != nil {
		return nil, err
	}
	if err := ValidateHex64(req.RegistryRecordHash, "registry_record_hash"); err != nil {
		return nil, err
	}
	if err := ValidateRouteID(req.RouteID); err != nil {
		return nil, err
	}

	body := &ExecuteRequest{
		ProgramID:              req.ProgramID,
		RouteID:                req.RouteID,
		RegistryRecordHash:     req.RegistryRecordHash,
		AIOutputText:           req.AIOutputText,
		Job:                    req.Job,
		PolicyContext:          req.PolicyContext,
		ExpectedPolicyHash:     req.ExpectedPolicyHash,
		AttestedContext:        req.AttestedContext,
		ReproducibilityContext: req.ReproducibilityContext,
		RequestSubstance:       req.RequestSubstance,
		AuthorizationChain:     req.AuthorizationChain,
		RegulatoryScaffolding:  req.RegulatoryScaffolding,
		CausalGraph:            req.CausalGraph,
	}
	if len(req.Payload) > 0 {
		body.Payload = base64.StdEncoding.EncodeToString(req.Payload)
	} else {
		body.PayloadText = req.PayloadText
	}
	return c.Execute(ctx, body)
}

// ── Listing + searching runs ───────────────────────────────────

// ListRunsParams shapes the optional filters for ListRuns. Zero-
// value fields are omitted from the query string so the orchestrator
// applies its defaults.
type ListRunsParams struct {
	Limit  int
	Offset int
	// Lenient asks the server to ignore or replace a value it cannot
	// read instead of refusing the request with a 400 *APIError.
	Lenient bool
}

// ListRuns fetches a page of runs scoped to the authenticated key.
// Returns a slice of summary records (without full ManifestJSON)
// plus the total count for pagination. An answer with no total gives 0;
// ListRunsPage tells that apart.
func (c *Client) ListRuns(ctx context.Context, params *ListRunsParams) ([]RunSummary, int64, error) {
	return c.listRunsAt(ctx, "/runs", params)
}

// ListRunsPage fetches the same page as ListRuns, and returns it as the
// server sent it: Total is nil when the answer carries no total, as the
// Python, Node and R SDKs give none. The server always sends a total,
// so for a real answer Total holds what ListRuns returns.
func (c *Client) ListRunsPage(ctx context.Context, params *ListRunsParams) (*RunsPage, error) {
	return c.listRunsPageAt(ctx, "/runs", params)
}

// RunsPage is one page of runs from ListRunsPage, SearchRunsPage or
// ListAccountRunsPage.
type RunsPage struct {
	// Runs are the summary records of this page.
	Runs []RunSummary

	// Total counts every match, not just this page. It is nil when the
	// answer carries no total.
	Total *int64
}

// totalOrZero is Total, or 0 when the answer carried none, as ListRuns,
// SearchRuns and ListAccountRuns return it.
func (p *RunsPage) totalOrZero() int64 {
	if p.Total == nil {
		return 0
	}
	return *p.Total
}

// listRunsAt fetches a page of runs from path, /runs or /account/runs.
func (c *Client) listRunsAt(ctx context.Context, path string, params *ListRunsParams) ([]RunSummary, int64, error) {
	page, pageErr := c.listRunsPageAt(ctx, path, params)
	if pageErr != nil {
		return nil, 0, pageErr
	}
	return page.Runs, page.totalOrZero(), nil
}

// listRunsPageAt fetches a page of runs from path, /runs or
// /account/runs, with its total as sent.
func (c *Client) listRunsPageAt(ctx context.Context, path string, params *ListRunsParams) (*RunsPage, error) {
	if err := c.requireAPIKey(); err != nil {
		return nil, err
	}
	q := url.Values{}
	if params != nil {
		if params.Limit > 0 {
			q.Set("limit", strconv.Itoa(params.Limit))
		}
		if params.Offset > 0 {
			q.Set("offset", strconv.Itoa(params.Offset))
		}
		if params.Lenient {
			q.Set("lenient", "1")
		}
	}
	if encoded := q.Encode(); encoded != "" {
		path += "?" + encoded
	}
	var out struct {
		OK    bool         `json:"ok"`
		Runs  []RunSummary `json:"runs"`
		Total *int64       `json:"total"`
	}
	if err := c.doRequest(ctx, "GET", path, nil, &out); err != nil {
		return nil, err
	}
	return &RunsPage{Runs: out.Runs, Total: out.Total}, nil
}

// RunSummary is the lightweight projection used in /runs and
// /runs/search responses. Excludes the heavy ManifestJSON; call
// GetRun for the full sealed manifest.
type RunSummary struct {
	ID int64 `json:"id"`

	// APIKeyID is the key that requested the run.
	APIKeyID int64 `json:"api_key_id"`

	CreatedAt    string `json:"created_at"`
	ProgramID    Hex64  `json:"program_id"`
	RouteID      string `json:"route_id"`
	ManifestHash Hex64  `json:"manifest_hash"`
	Status       string `json:"status"`
	OutcomeKind  string `json:"outcome_kind,omitempty"`

	DurationMS      int64  `json:"duration_ms,omitempty"`
	ErrorStage      string `json:"error_stage,omitempty"`
	ExecutionRegion string `json:"execution_region,omitempty"`
}

// ── Sealed-artifact retrieval ──────────────────────────────────
//
// Every getter below, and GetAttestationGapReceipt, GetCESAuditRecord
// and GetRunReport, decodes numbers as float64 except an integer above
// 2^53 in magnitude, which a float64 would round: that one comes back as
// a json.Number with its exact digits, so json.Marshal of the map writes
// the receipt as sealed and its hash still matches.

// GetAllowToken returns the sealed PEPG AllowToken for an admitted
// run. Returns *NotFoundError when the run was denied or had no
// PEPG admission.
func (c *Client) GetAllowToken(ctx context.Context, runID int64) (map[string]any, error) {
	return c.getRunArtifact(ctx, runID, "allow-token")
}

// GetDenyReceipt returns the sealed PEPG DenyReceipt for a denied
// run. Returns *NotFoundError when the run was admitted.
func (c *Client) GetDenyReceipt(ctx context.Context, runID int64) (map[string]any, error) {
	return c.getRunArtifact(ctx, runID, "deny-receipt")
}

// GetCCVHaltReceipt returns the sealed CCVHaltReceipt for a run
// that breached its per-run runtime budget. Returns *NotFoundError
// for runs that didn't halt under CCV.
func (c *Client) GetCCVHaltReceipt(ctx context.Context, runID int64) (map[string]any, error) {
	return c.getRunArtifact(ctx, runID, "ccv-halt-receipt")
}

// GetMACCHaltReceipt returns the sealed MACCHaltReceipt for a run
// that breached its tenant cumulative budget. Returns *NotFoundError
// for runs that didn't halt under MACC.
func (c *Client) GetMACCHaltReceipt(ctx context.Context, runID int64) (map[string]any, error) {
	return c.getRunArtifact(ctx, runID, "macc-halt-receipt")
}

// GetAivpT4HaltReceipt returns the sealed AIVP halt receipt for a
// run whose AIVP governance returned a non-RELEASE decision.
// Returns *NotFoundError on RELEASE outcomes.
func (c *Client) GetAivpT4HaltReceipt(ctx context.Context, runID int64) (map[string]any, error) {
	return c.getRunArtifact(ctx, runID, "aivp-t4-halt-receipt")
}

func (c *Client) getRunArtifact(ctx context.Context, runID int64, suffix string) (map[string]any, error) {
	if err := c.requireAPIKey(); err != nil {
		return nil, err
	}
	if runID <= 0 {
		return nil, invalidf("verdifax: runID must be > 0")
	}
	raw := rawResponse{}
	path := fmt.Sprintf("/runs/%d/%s", runID, suffix)
	if err := c.doRequest(ctx, "GET", path, nil, &raw); err != nil {
		return nil, err
	}
	out, decodeErr := decodeExactJSON(raw.Body)
	if decodeErr != nil {
		return nil, fmt.Errorf("verdifax: decode response body: %w (body=%q)", decodeErr, raw.Body)
	}
	return out, nil
}

// maxExactFloatInteger is 2^53, the largest magnitude below which a
// float64 holds every integer exactly.
const maxExactFloatInteger = 1 << 53

// decodeExactJSON decodes a JSON object into map[string]any the way
// encoding/json does, numbers as float64, except an integer a float64
// cannot hold exactly (magnitude above 2^53), which stays a json.Number
// with its exact digits. json.Marshal of the result then writes every
// sealed integer as the server sent it, so a saved receipt still hashes.
func decodeExactJSON(body []byte) (map[string]any, error) {
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.UseNumber()
	out := map[string]any{}
	if decodeErr := decoder.Decode(&out); decodeErr != nil {
		return nil, decodeErr
	}
	if decoder.More() {
		return nil, errors.New("invalid character after top-level value")
	}
	if out == nil {
		out = map[string]any{}
	}
	for key, value := range out {
		out[key] = exactNumbers(value)
	}
	return out, nil
}

// exactNumbers turns each json.Number in value back into a float64 when
// the float64 holds it exactly, keeping json.Number only for an integer
// above 2^53 in magnitude (or a number a float64 cannot hold at all).
func exactNumbers(value any) any {
	switch typed := value.(type) {
	case map[string]any:
		for key, item := range typed {
			typed[key] = exactNumbers(item)
		}
		return typed
	case []any:
		for index, item := range typed {
			typed[index] = exactNumbers(item)
		}
		return typed
	case json.Number:
		text := string(typed)
		if !strings.ContainsAny(text, ".eE") {
			whole, intErr := strconv.ParseInt(text, 10, 64)
			if intErr != nil || whole > maxExactFloatInteger || whole < -maxExactFloatInteger {
				return typed
			}
			return float64(whole)
		}
		number, floatErr := typed.Float64()
		if floatErr != nil {
			return typed
		}
		return number
	}
	return value
}

// ── Audit PDF ───────────────────────────────────────────────────

// PDFFormat selects which audit-PDF variant to render. Defaults to
// FormatComprehensive when unset.
type PDFFormat string

const (
	FormatBrief         PDFFormat = "brief"
	FormatAuditor       PDFFormat = "auditor"
	FormatLegal         PDFFormat = "legal"
	FormatComprehensive PDFFormat = "comprehensive"
)

// AuditPDFOptions are the optional parts of an audit PDF request.
type AuditPDFOptions struct {
	// AiOutputText is the AI's exact answer. The report prints it on its
	// first page, marked as supplied by the caller, only when its SHA-256
	// is the hash the record seals; other text is refused with a 422
	// *APIError. Verdifax stores only the hash.
	AiOutputText string
	// Fallback "comprehensive" asks for the comprehensive report when the
	// format is not one of the four names. Without it, a format the server
	// does not know is refused with a 400 *APIError that lists the four
	// names, so the caller never receives a different report than the one
	// asked for without asking for that.
	Fallback string
}

// FallbackComprehensive is the one value AuditPDFOptions.Fallback accepts.
const FallbackComprehensive = "comprehensive"

// DownloadAuditPDF streams the audit PDF bytes for a run. Caller
// owns the io.Writer (file, buffer, HTTP response). The PDF format
// defaults to FormatComprehensive when format is empty; a format the
// server does not know is refused with a 400 *APIError.
func (c *Client) DownloadAuditPDF(ctx context.Context, runID int64, format PDFFormat, w io.Writer) error {
	return c.DownloadAuditPDFWithOptions(ctx, runID, format, AuditPDFOptions{}, w)
}

// reportAnswerBody is the body of a report request that carries the AI's
// answer.
type reportAnswerBody struct {
	Format       PDFFormat `json:"format,omitempty"`
	Fallback     string    `json:"fallback,omitempty"`
	AiOutputText string    `json:"ai_output_text"`
}

// DownloadAuditPDFWithAnswer is DownloadAuditPDF with the AI's exact answer
// printed on the report's first page, marked as supplied by the caller.
// Verdifax stores only the answer's SHA-256; the server prints the text only
// when its SHA-256 is the hash the record seals, and refuses any other text
// with a 422 *APIError. The text is used for this one report and kept nowhere.
func (c *Client) DownloadAuditPDFWithAnswer(ctx context.Context, runID int64, format PDFFormat, aiOutputText string, w io.Writer) error {
	if aiOutputText == "" {
		return invalid("verdifax: aiOutputText is required")
	}
	return c.DownloadAuditPDFWithOptions(ctx, runID, format, AuditPDFOptions{AiOutputText: aiOutputText}, w)
}

// DownloadAuditPDFWithOptions writes a run's audit PDF with the options
// set: the AI's answer to print, and the fallback for an unknown format.
func (c *Client) DownloadAuditPDFWithOptions(ctx context.Context, runID int64, format PDFFormat, opts AuditPDFOptions, w io.Writer) error {
	if err := c.requireAPIKey(); err != nil {
		return err
	}
	if runID <= 0 {
		return invalidf("verdifax: runID must be > 0")
	}
	return c.writeReportPDF(ctx, fmt.Sprintf("/runs/%d/report.pdf", runID), format, opts, w)
}

// DownloadPublicAuditPDF writes the audit PDF of a published record that a
// share token points to. No API key needed. With a non-empty aiOutputText
// the report prints that answer, as DownloadAuditPDFWithAnswer does, only
// when it is the answer the record seals.
func (c *Client) DownloadPublicAuditPDF(ctx context.Context, token string, format PDFFormat, aiOutputText string, w io.Writer) error {
	return c.DownloadPublicAuditPDFWithOptions(ctx, token, format, AuditPDFOptions{AiOutputText: aiOutputText}, w)
}

// DownloadPublicAuditPDFWithOptions is DownloadPublicAuditPDF with every
// option of DownloadAuditPDFWithOptions. No API key needed.
func (c *Client) DownloadPublicAuditPDFWithOptions(ctx context.Context, token string, format PDFFormat, opts AuditPDFOptions, w io.Writer) error {
	if err := checkShareToken(token); err != nil {
		return err
	}
	return c.writeReportPDF(ctx, "/public/runs/"+url.PathEscape(token)+"/report.pdf", format, opts, w)
}

// writeReportPDF sends a report request: a GET with the format and the
// fallback, or, with the AI's answer, a POST carrying all three.
func (c *Client) writeReportPDF(ctx context.Context, path string, format PDFFormat, opts AuditPDFOptions, w io.Writer) error {
	if opts.AiOutputText != "" {
		return c.writeRawBody(ctx, "POST", path, reportAnswerBody{format, opts.Fallback, opts.AiOutputText}, w)
	}
	q := url.Values{}
	if format != "" {
		q.Set("format", string(format))
	}
	if opts.Fallback != "" {
		q.Set("fallback", opts.Fallback)
	}
	if len(q) > 0 {
		path += "?" + q.Encode()
	}
	return c.writeRawBody(ctx, "GET", path, nil, w)
}

// writeRawBody sends a request and writes the undecoded response body to w.
func (c *Client) writeRawBody(ctx context.Context, method, path string, body any, w io.Writer) error {
	if w == nil {
		return invalid("verdifax: a writer is required")
	}
	var raw rawResponse
	if err := c.doRequest(ctx, method, path, body, &raw); err != nil {
		return err
	}
	_, err := w.Write(raw.Body)
	return err
}

// ── CRES, deletion receipts ──────────────────────────────────

// ListDeletionReceipts returns every CRES DeletionReceipt bound to
// a run, ordered by deletion_clock ascending. Empty slice when the
// run has no receipts.
func (c *Client) ListDeletionReceipts(ctx context.Context, runID int64) ([]DeletionReceipt, error) {
	if err := c.requireAPIKey(); err != nil {
		return nil, err
	}
	if runID <= 0 {
		return nil, invalidf("verdifax: runID must be > 0")
	}
	var out struct {
		OK       bool              `json:"ok"`
		RunID    int64             `json:"run_id"`
		Count    int               `json:"count"`
		Receipts []DeletionReceipt `json:"receipts"`
	}
	if err := c.doRequest(ctx, "GET", fmt.Sprintf("/runs/%d/deletion-receipts", runID), nil, &out); err != nil {
		return nil, err
	}
	return out.Receipts, nil
}

// AdminEraseRequest is the body shape for AdminErase. CiphertextHash
// is the SHA-256 hex of the ciphertext that was sealed for the field
// at encryption time, the caller looks this up in their own records.
type AdminEraseRequest struct {
	RunID          int64  `json:"run_id"`
	FieldPath      string `json:"field_path"`
	CiphertextHash Hex64  `json:"ciphertext_hash"`
	DSARReference  string `json:"dsar_reference,omitempty"`
}

// AdminErase issues a CRES key-shred and returns the sealed
// DeletionReceipt. Auth-gated.
func (c *Client) AdminErase(ctx context.Context, req *AdminEraseRequest) (*DeletionReceipt, error) {
	if err := c.requireAPIKey(); err != nil {
		return nil, err
	}
	if req == nil {
		return nil, invalidf("verdifax: AdminEraseRequest is required")
	}
	if err := ValidateHex64(req.CiphertextHash, "ciphertext_hash"); err != nil {
		return nil, err
	}
	if req.RunID <= 0 {
		return nil, invalidf("verdifax: RunID must be > 0")
	}
	if req.FieldPath == "" {
		return nil, invalidf("verdifax: FieldPath is required")
	}
	var out struct {
		OK      bool             `json:"ok"`
		Receipt *DeletionReceipt `json:"deletion_receipt"`
	}
	if err := c.doRequest(ctx, "POST", "/admin/erase", req, &out); err != nil {
		return nil, err
	}
	if out.Receipt == nil {
		return nil, errors.New("verdifax: the erase answer has no deletion_receipt")
	}
	return out.Receipt, nil
}

// ── DCAE stateless verification ────────────────────────────────

// DCAEVerify submits a sealed ProofBundle to the orchestrator's
// stateless DCAE verifier and returns the verdict. No auth required;
// the endpoint is anonymous so any third party can use it.
func (c *Client) DCAEVerify(ctx context.Context, bundle *DCAEProofBundle) (*DCAEVerdict, error) {
	if bundle == nil {
		return nil, invalidf("verdifax: DCAEProofBundle is required")
	}
	out := &DCAEVerdict{}
	if err := c.doRequest(ctx, "POST", "/dcae/verify", bundle, out); err != nil {
		return nil, err
	}
	return out, nil
}

// ── Admin: API keys ───────────────────────────────────────────

// AdminCreateKeyResponse is the body returned by POST /admin/keys.
// Secret is shown ONCE at creation; the orchestrator stores only
// its hash afterwards.
type AdminCreateKeyResponse struct {
	OK     bool   `json:"ok"`
	ID     int64  `json:"id"`
	Name   string `json:"name"`
	Secret string `json:"secret"`
	Hint   string `json:"hint"`

	// AccountID is the account the key belongs to for life, as
	// account-N.
	AccountID string `json:"account_id,omitempty"`
}

// AdminCreateKeyOptions is the optional part of AdminCreateKey.
type AdminCreateKeyOptions struct {
	// AccountID puts the customer key in an existing account, by its
	// number (7 for account-7). Zero leaves it out, and the key gets an
	// account of its own. A key never moves to another account.
	AccountID int64
}

// AdminCreateKey provisions a new API key with the given name.
// Returns the secret exactly once, store it immediately. Pass at most
// one AdminCreateKeyOptions.
func (c *Client) AdminCreateKey(ctx context.Context, name string, opts ...AdminCreateKeyOptions) (*AdminCreateKeyResponse, error) {
	if err := c.requireAPIKey(); err != nil {
		return nil, err
	}
	if name == "" {
		return nil, invalidf("verdifax: name is required for AdminCreateKey")
	}
	if len(opts) > 1 {
		return nil, invalid("verdifax: AdminCreateKey takes at most one AdminCreateKeyOptions")
	}
	body := struct {
		Name      string `json:"name"`
		AccountID int64  `json:"account_id,omitempty"`
	}{Name: name}
	if len(opts) == 1 {
		if opts[0].AccountID < 0 {
			return nil, invalid("verdifax: AccountID cannot be negative")
		}
		body.AccountID = opts[0].AccountID
	}
	out := &AdminCreateKeyResponse{}
	if err := c.doRequest(ctx, "POST", "/admin/keys", body, out); err != nil {
		return nil, err
	}
	return out, nil
}

// AdminAPIKey is the projection returned by AdminListKeys. Secrets
// are NEVER surfaced, only metadata.
type AdminAPIKey struct {
	ID         int64  `json:"id"`
	Name       string `json:"name"`
	CreatedAt  string `json:"created_at"`
	LastUsedAt string `json:"last_used_at,omitempty"`
	RunCount   int64  `json:"run_count"`
	Revoked    bool   `json:"revoked"`
}

// AdminListKeys lists every API key in the deployment. Auth-gated.
func (c *Client) AdminListKeys(ctx context.Context) ([]AdminAPIKey, error) {
	if err := c.requireAPIKey(); err != nil {
		return nil, err
	}
	var out struct {
		OK   bool          `json:"ok"`
		Keys []AdminAPIKey `json:"keys"`
	}
	if err := c.doRequest(ctx, "GET", "/admin/keys", nil, &out); err != nil {
		return nil, err
	}
	return out.Keys, nil
}

// AdminRevokeKey revokes an API key by ID. The key cannot be used
// for further authenticated requests after this returns.
func (c *Client) AdminRevokeKey(ctx context.Context, keyID int64) error {
	if err := c.requireAPIKey(); err != nil {
		return err
	}
	if keyID <= 0 {
		return invalidf("verdifax: keyID must be > 0")
	}
	return c.doRequest(ctx, "DELETE", fmt.Sprintf("/admin/keys/%d", keyID), nil, nil)
}

// ── Shared types ──────────────────────────────────────────────

// DeletionReceipt mirrors the orchestrator's CRES DeletionReceipt
// shape. JSON tags use lowercase_snake_case to match the API's
// /admin/erase + /runs/{id}/deletion-receipts response shape.
type DeletionReceipt struct {
	PreimageVersion       string `json:"preimage_version"`
	EnvelopeID            string `json:"envelope_id"`
	FieldPath             string `json:"field_path"`
	DeletionClock         string `json:"deletion_clock"`
	ActorID               string `json:"actor_id"`
	CiphertextHashAtShred Hex64  `json:"ciphertext_hash_at_shred"`
	DSARReference         string `json:"dsar_reference,omitempty"`
	EngineVersion         string `json:"engine_version"`
	ReceiptHash           Hex64  `json:"receipt_hash"`
	ID                    int64  `json:"id,omitempty"`
}

// DCAEProofBundle is the input shape POST /dcae/verify accepts.
type DCAEProofBundle struct {
	PreimageVersion           string `json:"preimage_version,omitempty"`
	EnvelopeID                string `json:"envelope_id"`
	EnvelopeHash              Hex64  `json:"envelope_hash"`
	AerHash                   Hex64  `json:"aer_hash"`
	ZkspBindingHash           Hex64  `json:"zksp_binding_hash"`
	FormalVerifierStatus      string `json:"formal_verifier_status"`
	ManifestHash              Hex64  `json:"manifest_hash"`
	CanonicalManifestPreimage string `json:"canonical_manifest_preimage"`
}

// DCAEVerdict is the output shape /dcae/verify returns.
type DCAEVerdict struct {
	Verified            bool   `json:"verified"`
	FailureReason       string `json:"failure_reason,omitempty"`
	VerifiedClosureHash Hex64  `json:"verified_closure_hash,omitempty"`
	EngineVersion       string `json:"engine_version"`
}
