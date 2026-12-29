package verdifax

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"sort"
	"strings"
)

// The account's own program list (December 20, 2026). A run of an account
// whose program check is required (AccountSettingProgramCheck; production's
// default) is refused before transport unless it names an active record of
// its own account's list by its registry_record_hash. Only the owner adds to
// or takes from the list, each change signed by the owner key's request key
// over the record's hash and sealed in the account's signal feed.
const (
	accountProgramsPath       = "/account/programs"
	accountProgramsRevokePath = "/account/programs/revoke"
	programRegisteredChange   = "program.registered"
	programRevokedChange      = "program.revoked"
	programMaxVersionBytes    = 64
	programMaxRoutes          = 256
	programMaxRouteBytes      = 200
)

// The hardware classes a program record may name. HardwareClassSevSnp: the
// program runs only on a server that can make hardware reports; whether a
// run must carry a verified one is the account's hardware requirement.
// HardwareClassNoneDevelopment: a run may run with or without hardware.
// HardwareClassTPM2 is registered but refused at run time until it is
// attestable.
const (
	HardwareClassSevSnp          = "SEV_SNP_VM"
	HardwareClassNoneDevelopment = "NONE_DEVELOPMENT"
	HardwareClassTPM2            = "TPM2_PHYSICAL"
)

// ProgramRequirement is the program check a run ran under, or an account's
// runs run under. Value is ProgramCheckRequired or ProgramCheckNotRequired.
// Source is "account" when the owner chose it, "default" when the owner has
// not, or "server" when the server checks every run against its own list.
type ProgramRequirement struct {
	Value  string `json:"value"`
	Source string `json:"source"`
}

// ProgramRecordInput is what RegisterAccountProgram registers.
type ProgramRecordInput struct {
	// ProgramID is 64 lowercase hex characters naming the program; runs send
	// it as program_id.
	ProgramID string
	// ProgramVersion is the owner's label for this version, 1 to 64 bytes.
	ProgramVersion string
	// ProgramHash is 64 lowercase hex characters: the SHA-256 of the
	// program's content as the owner defines it.
	ProgramHash string
	// HardwareClass is HardwareClassSevSnp, HardwareClassNoneDevelopment or
	// HardwareClassTPM2.
	HardwareClass string
	// Routes are the routes the program may run on, 1 to 256, each once.
	Routes []string
}

// ProgramRecord is a program record of the account's list.
type ProgramRecord struct {
	ProgramID      string   `json:"program_id"`
	ProgramVersion string   `json:"program_version"`
	ProgramHash    string   `json:"program_hash"`
	HardwareClass  string   `json:"hardware_class"`
	Routes         []string `json:"routes"`
	// RecordHash is the value runs send as registry_record_hash.
	RecordHash string `json:"record_hash"`
	// Status is "active" or "revoked".
	Status    string `json:"status"`
	CreatedAt string `json:"created_at"`
}

// ProgramRegistrationResult is the answer of RegisterAccountProgram.
// AccountChange is nil when the same record was already registered.
type ProgramRegistrationResult struct {
	OK            bool           `json:"ok"`
	Record        *ProgramRecord `json:"record"`
	AccountChange *AccountChange `json:"account_change"`
}

// ProgramRevocationResult is the answer of RevokeAccountProgram.
type ProgramRevocationResult struct {
	OK            bool           `json:"ok"`
	RecordHash    string         `json:"record_hash"`
	Revoked       bool           `json:"revoked"`
	AccountChange *AccountChange `json:"account_change"`
}

// ProgramListResult is the answer of ListAccountPrograms.
type ProgramListResult struct {
	OK           bool                `json:"ok"`
	Count        int                 `json:"count"`
	Records      []ProgramRecord     `json:"records"`
	ProgramCheck *ProgramRequirement `json:"program_check"`
}

// ProgramRecordHash is the hash of a program record, as the server computes
// it: SHA-256 over "program.registry.v1." followed by the program id,
// version, program hash, hardware class and each route in sorted order, each
// written as its length in bytes, a colon and the field. The owner signs it
// to register or revoke the record.
func ProgramRecordHash(programID, programVersion, programHash, hardwareClass string, routes []string) string {
	sorted := append([]string(nil), routes...)
	sort.Strings(sorted)
	var b strings.Builder
	b.WriteString("program.registry.v1.")
	for _, f := range append([]string{programID, programVersion, programHash, hardwareClass}, sorted...) {
		fmt.Fprintf(&b, "%d:%s", len(f), f)
	}
	sum := sha256.Sum256([]byte(b.String()))
	return hex.EncodeToString(sum[:])
}

// checkProgramRecord refuses a record the server would refuse.
func checkProgramRecord(rec ProgramRecordInput) error {
	if idErr := ValidateHex64(rec.ProgramID, "program_id"); idErr != nil {
		return idErr
	}
	if hashErr := ValidateHex64(rec.ProgramHash, "program_hash"); hashErr != nil {
		return hashErr
	}
	if n := len(rec.ProgramVersion); n < 1 || n > programMaxVersionBytes {
		return invalidf("verdifax: program_version must be 1 to %d bytes (got %d)", programMaxVersionBytes, n)
	}
	switch rec.HardwareClass {
	case HardwareClassSevSnp, HardwareClassNoneDevelopment, HardwareClassTPM2:
	default:
		return invalidf("verdifax: hardware_class must be %q, %q or %q (got %q)", HardwareClassSevSnp, HardwareClassNoneDevelopment,
			HardwareClassTPM2, rec.HardwareClass)
	}
	if n := len(rec.Routes); n < 1 || n > programMaxRoutes {
		return invalidf("verdifax: routes must hold 1 to %d routes (got %d)", programMaxRoutes, n)
	}
	seen := map[string]bool{}
	for _, route := range rec.Routes {
		if n := len(route); n < 1 || n > programMaxRouteBytes {
			return invalidf("verdifax: each route must be 1 to %d bytes (got %d)", programMaxRouteBytes, n)
		}
		if seen[route] {
			return invalidf("verdifax: routes must name each route once (%q twice)", route)
		}
		seen[route] = true
	}
	return nil
}

// RegisterAccountProgram adds a program record to the account's own list
// with POST /account/programs. Needs the owner key. The client computes the
// record's hash (ProgramRecordHash) and signs program.registered over it
// with its SigningKey, the owner key's request key; a client without one
// gets ErrSigningKeyRequired before anything is sent. Registering the same
// record again changes nothing and seals nothing (AccountChange is nil); the
// same program and version with other content is refused with HTTP 409. The
// answer's record must carry the hash this client computed, and a sealed
// change the action, hash, decider and signature this client sent, or
// RegisterAccountProgram returns an error.
func (c *Client) RegisterAccountProgram(ctx context.Context, rec ProgramRecordInput, opts *OwnerChangeOptions) (*ProgramRegistrationResult, error) {
	if keyErr := c.requireAPIKey(); keyErr != nil {
		return nil, keyErr
	}
	if recErr := checkProgramRecord(rec); recErr != nil {
		return nil, recErr
	}
	signer, signerErr := c.ownerChangeSigner()
	if signerErr != nil {
		return nil, signerErr
	}
	account, accountErr := c.ownerAccountLabel(ctx, opts)
	if accountErr != nil {
		return nil, accountErr
	}
	recordHash := ProgramRecordHash(rec.ProgramID, rec.ProgramVersion, rec.ProgramHash, rec.HardwareClass, rec.Routes)
	sig, signErr := signOwnerChange(signer, account, programRegisteredChange, recordHash)
	if signErr != nil {
		return nil, signErr
	}
	body := struct {
		ProgramID      string          `json:"program_id"`
		ProgramVersion string          `json:"program_version"`
		ProgramHash    string          `json:"program_hash"`
		HardwareClass  string          `json:"hardware_class"`
		Routes         []string        `json:"routes"`
		OwnerSignature *OwnerSignature `json:"owner_signature"`
	}{rec.ProgramID, rec.ProgramVersion, rec.ProgramHash, rec.HardwareClass, rec.Routes, sig}
	out := &ProgramRegistrationResult{}
	if postErr := c.doRequest(ctx, "POST", accountProgramsPath, body, out); postErr != nil {
		return nil, postErr
	}
	if out.Record == nil || out.Record.RecordHash != recordHash {
		return nil, errors.New("verdifax: the program record the server returned has another record_hash than this client computed")
	}
	if got := out.AccountChange; got != nil && (got.Action != programRegisteredChange || got.Value != recordHash ||
		got.DecidedBy != DecidedByOwner || !sealsOwnerSignature(got.OwnerSignature, sig, signer.publicKeyBase64())) {
		return nil, errors.New("verdifax: the program registration response is not the change this client signed: its action, value, decided_by or owner_signature differs")
	}
	return out, nil
}

// RevokeAccountProgram revokes an active program record of the account's
// list with POST /account/programs/revoke. Needs the owner key. The client
// signs program.revoked over the record hash; the change is sealed in the
// account's signal feed, and a later run naming the record is refused. The
// server answers HTTP 404 for a record the list does not hold and 409 for
// one already revoked. The sealed change must carry the action, hash,
// decider and signature this client sent, or RevokeAccountProgram returns
// an error.
func (c *Client) RevokeAccountProgram(ctx context.Context, recordHash string, opts *OwnerChangeOptions) (*ProgramRevocationResult, error) {
	if keyErr := c.requireAPIKey(); keyErr != nil {
		return nil, keyErr
	}
	if hashErr := ValidateHex64(recordHash, "record_hash"); hashErr != nil {
		return nil, hashErr
	}
	signer, signerErr := c.ownerChangeSigner()
	if signerErr != nil {
		return nil, signerErr
	}
	account, accountErr := c.ownerAccountLabel(ctx, opts)
	if accountErr != nil {
		return nil, accountErr
	}
	sig, signErr := signOwnerChange(signer, account, programRevokedChange, recordHash)
	if signErr != nil {
		return nil, signErr
	}
	body := struct {
		RecordHash     string          `json:"record_hash"`
		OwnerSignature *OwnerSignature `json:"owner_signature"`
	}{recordHash, sig}
	out := &ProgramRevocationResult{}
	if postErr := c.doRequest(ctx, "POST", accountProgramsRevokePath, body, out); postErr != nil {
		return nil, postErr
	}
	if got := out.AccountChange; got == nil || got.Action != programRevokedChange || got.Value != recordHash ||
		got.DecidedBy != DecidedByOwner || !sealsOwnerSignature(got.OwnerSignature, sig, signer.publicKeyBase64()) {
		return nil, errors.New("verdifax: the program revocation response is not the change this client signed: its action, value, decided_by or owner_signature differs")
	}
	return out, nil
}

// ListAccountPrograms reads the account's own program records, newest
// first, and the program check its runs run under, with GET
// /account/programs. Needs the owner key.
func (c *Client) ListAccountPrograms(ctx context.Context) (*ProgramListResult, error) {
	if keyErr := c.requireAPIKey(); keyErr != nil {
		return nil, keyErr
	}
	out := &ProgramListResult{}
	if getErr := c.doRequest(ctx, "GET", accountProgramsPath, nil, out); getErr != nil {
		return nil, getErr
	}
	return out, nil
}
