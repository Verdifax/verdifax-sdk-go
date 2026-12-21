package verdifax

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"net/http/httptest"
	"sort"
	"strconv"
	"strings"
	"testing"
)

const (
	testProgramID   = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	testProgramHash = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
)

// writtenOutRecordHash is the server's record hash, written out independently
// of the SDK.
func writtenOutRecordHash(fields []string, routes []string) string {
	sorted := append([]string(nil), routes...)
	sort.Strings(sorted)
	text := "program.registry.v1."
	for _, f := range append(append([]string(nil), fields...), sorted...) {
		text += strconv.Itoa(len(f)) + ":" + f
	}
	sum := sha256.Sum256([]byte(text))
	return hex.EncodeToString(sum[:])
}

// The record hash is the orchestrator's registry.RecordHash: the two values
// were computed with it.
func TestProgramRecordHashIsTheServers(t *testing.T) {
	cases := []struct {
		version, class string
		routes         []string
		want           string
	}{
		{"1.0.0", HardwareClassNoneDevelopment, []string{"route-signed"}, "3593636109f897d53d9b51174a4650731ba8014bb9f68151c728359edd0c463e"},
		{"2.0.0-\u00e9", HardwareClassSevSnp, []string{"route-z", "route-a"}, "46c3d950d6e644a537ea8c07f3e4eb88bb21c97333e532650bd668048aa225e3"},
	}
	for _, tc := range cases {
		if got := ProgramRecordHash(testProgramID, tc.version, testProgramHash, tc.class, tc.routes); got != tc.want {
			t.Errorf("%s: %s, want %s", tc.version, got, tc.want)
		}
		if got := writtenOutRecordHash([]string{testProgramID, tc.version, testProgramHash, tc.class}, tc.routes); got != tc.want {
			t.Errorf("%s written out: %s", tc.version, got)
		}
	}
}

func testRecord() ProgramRecordInput {
	return ProgramRecordInput{ProgramID: testProgramID, ProgramVersion: "1.0.0", ProgramHash: testProgramHash,
		HardwareClass: HardwareClassSevSnp, Routes: []string{"route-b", "route-a"}}
}

func programRecordAnswer(hash string) string {
	return `{"ok":true,"record":{"program_id":"` + testProgramID + `","program_version":"1.0.0","program_hash":"` + testProgramHash +
		`","hardware_class":"SEV_SNP_VM","routes":["route-a","route-b"],"record_hash":"` + hash + `","status":"active"},"account_change":RECORD}`
}

func programChange(action, value string) string {
	return strings.Replace(strings.Replace(accountChangeAnswer, "setting.verdifax_deletion", action, 1), `"value":"blocked"`, `"value":"`+value+`"`, 1)
}

func TestRegisterAccountProgramSignsTheRecordHashAndChecksTheSeal(t *testing.T) {
	want := writtenOutRecordHash([]string{testProgramID, "1.0.0", testProgramHash, HardwareClassSevSnp}, []string{"route-a", "route-b"})
	c, seen, _ := ownerEchoServer(t, "POST /account/programs", programRecordAnswer(want), programChange("program.registered", want), nil)
	out, err := c.RegisterAccountProgram(context.Background(), testRecord(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if out.Record.RecordHash != want || out.AccountChange == nil {
		t.Fatalf("answer %+v", out)
	}
	_, sig := ownerBody(t, (*seen)[1].Body, "hardware_class,owner_signature,program_hash,program_id,program_version,routes")
	if !ownerSignatureVerifies(t, sig, "account-7", "program.registered", want) {
		t.Fatal("the registration is not signed as program.registered over the record hash")
	}

	// The same record again: the server seals nothing.
	c, _, _ = ownerEchoServer(t, "POST /account/programs", strings.Replace(programRecordAnswer(want), "RECORD", "null", 1), "", nil)
	if out, err := c.RegisterAccountProgram(context.Background(), testRecord(), nil); err != nil || out.AccountChange != nil {
		t.Fatalf("already registered: %+v %v", out, err)
	}

	// An answer with another hash, or a seal with another value, is refused.
	c, _, _ = ownerEchoServer(t, "POST /account/programs", programRecordAnswer(strings.Repeat("f", 64)), programChange("program.registered", want), nil)
	if _, err := c.RegisterAccountProgram(context.Background(), testRecord(), nil); err == nil {
		t.Error("an answer with another record hash was accepted")
	}
	c, _, _ = ownerEchoServer(t, "POST /account/programs", programRecordAnswer(want), programChange("program.registered", strings.Repeat("e", 64)), nil)
	if _, err := c.RegisterAccountProgram(context.Background(), testRecord(), nil); err == nil {
		t.Error("a seal with another value was accepted")
	}
}

func TestRegisterAccountProgramRefusesABadRecordBeforeSending(t *testing.T) {
	many := make([]string, 257)
	for i := range many {
		many[i] = "r" + strconv.Itoa(i)
	}
	bad := map[string]func(*ProgramRecordInput){
		"upper-case id":   func(r *ProgramRecordInput) { r.ProgramID = strings.ToUpper(testProgramID) },
		"short hash":      func(r *ProgramRecordInput) { r.ProgramHash = testProgramHash[:63] },
		"empty version":   func(r *ProgramRecordInput) { r.ProgramVersion = "" },
		"long version":    func(r *ProgramRecordInput) { r.ProgramVersion = strings.Repeat("v", 65) },
		"unknown class":   func(r *ProgramRecordInput) { r.HardwareClass = "SGX" },
		"no routes":       func(r *ProgramRecordInput) { r.Routes = nil },
		"a route twice":   func(r *ProgramRecordInput) { r.Routes = []string{"r", "r"} },
		"a long route":    func(r *ProgramRecordInput) { r.Routes = []string{strings.Repeat("r", 201)} },
		"too many routes": func(r *ProgramRecordInput) { r.Routes = many },
		"an empty route":  func(r *ProgramRecordInput) { r.Routes = []string{""} },
	}
	for name, change := range bad {
		c, seen, _ := ownerEchoServer(t, "POST /account/programs", programRecordAnswer(""), "", nil)
		rec := testRecord()
		change(&rec)
		if _, err := c.RegisterAccountProgram(context.Background(), rec, nil); err == nil {
			t.Errorf("%s: accepted", name)
		}
		if len(*seen) != 0 {
			t.Errorf("%s: %d requests sent", name, len(*seen))
		}
	}
	c, err := NewClient(Config{BaseURL: "http://127.0.0.1:1", APIKey: "k"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.RegisterAccountProgram(context.Background(), testRecord(), nil); !errors.Is(err, ErrSigningKeyRequired) {
		t.Errorf("without a signing key: %v", err)
	}
}

func TestRevokeAccountProgramSignsTheRecordHashAndChecksTheSeal(t *testing.T) {
	hash := strings.Repeat("d", 64)
	wrapper := `{"ok":true,"record_hash":"` + hash + `","revoked":true,"account_change":RECORD}`
	c, seen, _ := ownerEchoServer(t, "POST /account/programs/revoke", wrapper, programChange("program.revoked", hash), nil)
	out, err := c.RevokeAccountProgram(context.Background(), hash, nil)
	if err != nil || !out.Revoked {
		t.Fatalf("%+v %v", out, err)
	}
	_, sig := ownerBody(t, (*seen)[1].Body, "owner_signature,record_hash")
	if !ownerSignatureVerifies(t, sig, "account-7", "program.revoked", hash) {
		t.Fatal("the revocation is not signed as program.revoked over the record hash")
	}
	c, _, _ = ownerEchoServer(t, "POST /account/programs/revoke", wrapper, programChange("program.registered", hash), nil)
	if _, err := c.RevokeAccountProgram(context.Background(), hash, nil); err == nil {
		t.Error("a seal with another action was accepted")
	}
	if _, err := c.RevokeAccountProgram(context.Background(), "nothex", nil); err == nil {
		t.Error("a bad hash was accepted")
	}
}

func TestSetAccountSettingSignsTheProgramCheck(t *testing.T) {
	for _, value := range []string{ProgramCheckRequired, ProgramCheckNotRequired} {
		c, seen, _ := ownerEchoServer(t, "PUT /account/settings/program-check", settingWrapper, programChange("setting.program_check", value), nil)
		if _, err := c.SetAccountSetting(context.Background(), AccountSettingProgramCheck, value, nil); err != nil {
			t.Fatalf("%s: %v", value, err)
		}
		_, sig := ownerBody(t, (*seen)[1].Body, "owner_signature,value")
		if !ownerSignatureVerifies(t, sig, "account-7", "setting.program_check", value) {
			t.Fatalf("%s: not signed as setting.program_check", value)
		}
	}
	c, seen, _ := ownerEchoServer(t, "PUT /account/settings/program-check", settingWrapper, accountChangeAnswer, nil)
	if _, err := c.SetAccountSetting(context.Background(), AccountSettingProgramCheck, SettingBlocked, nil); err == nil {
		t.Error("the program check accepted blocked")
	}
	if len(*seen) != 0 {
		t.Fatalf("a refused value was sent: %d requests", len(*seen))
	}
}

func TestListAccountProgramsReadsTheListAndTheCheck(t *testing.T) {
	var path string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path = r.Method + " " + r.URL.Path
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true,"count":1,"records":[{"program_id":"` + testProgramID + `","program_version":"1.0.0","program_hash":"` + testProgramHash +
			`","hardware_class":"SEV_SNP_VM","routes":["route-a"],"record_hash":"` + strings.Repeat("d", 64) + `","status":"revoked"}],"program_check":{"value":"required","source":"default"}}`))
	}))
	t.Cleanup(srv.Close)
	c, err := NewClient(Config{BaseURL: srv.URL, APIKey: "k"})
	if err != nil {
		t.Fatal(err)
	}
	out, err := c.ListAccountPrograms(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if path != "GET /account/programs" || out.Count != 1 || len(out.Records) != 1 || out.Records[0].Status != "revoked" ||
		out.ProgramCheck == nil || out.ProgramCheck.Value != "required" || out.ProgramCheck.Source != "default" {
		t.Fatalf("ListAccountPrograms sent %s and read %+v", path, out)
	}
	if _, err := (&Client{}).ListAccountPrograms(context.Background()); err == nil {
		t.Error("ListAccountPrograms with no API key sent a request")
	}
}
