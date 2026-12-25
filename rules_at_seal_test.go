package verdifax

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"
)

// The shared vector of run.sealed records with and without rules_at_seal
// (the server's internal/artifacts/testdata/run-sealed-rules-at-seal-vector.json),
// copied unchanged into testdata.

type rulesAtSealSample struct {
	Name   string          `json:"name"`
	Record json.RawMessage `json:"record"`
}

func readRulesAtSealVector(t *testing.T) []rulesAtSealSample {
	t.Helper()
	raw, readErr := os.ReadFile("testdata/run-sealed-rules-at-seal-vector.json")
	if readErr != nil {
		t.Fatal(readErr)
	}
	var v struct {
		Records []rulesAtSealSample `json:"records"`
	}
	if decodeErr := json.Unmarshal(raw, &v); decodeErr != nil {
		t.Fatal(decodeErr)
	}
	if len(v.Records) != 3 {
		t.Fatalf("the vector holds %d records, want 3", len(v.Records))
	}
	return v.Records
}

// A run.sealed feed entry that carries rules_at_seal comes back from
// GetSignals as the exact bytes the server sent, with program_record and
// without it, and RunSealedRecord reads every field of it and saves the same
// bytes. An entry without the field reads as before.
func TestARunSealedEntryWithRulesAtSealIsReadAsSent(t *testing.T) {
	samples := readRulesAtSealVector(t)
	events := make([]string, len(samples))
	for i, sample := range samples {
		events[i] = fmt.Sprintf(`{"specversion":"1.0","id":"account-7/%d","type":"com.verdifax.run.sealed","data":{"form":"verdifax.signal.v1",`+
			`"kind":"run.sealed","account":"account-7","sequence":%d,"entry":%s}}`, i+1, i+1, sample.Record)
	}
	page := fmt.Sprintf(`{"events":[%s],"next_after":%d,"newest":%d}`, strings.Join(events, ","), len(samples), len(samples))
	feed, _ := parityServer(t, Config{}, 200, page)
	read, readErr := feed.GetSignals(context.Background(), &GetSignalsOptions{})
	if readErr != nil {
		t.Fatal(readErr)
	}
	if len(read.Events) != len(samples) {
		t.Fatalf("read %d events, want %d", len(read.Events), len(samples))
	}

	type want struct {
		hardware      HardwareRequirement
		programCheck  ProgramRequirement
		programRecord string
	}
	wants := map[string]*want{
		"no rules_at_seal: the rules did not change while the run ran": nil,
		"rules_at_seal without program_record, after every other optional field": {
			hardware:     HardwareRequirement{Value: "required:aws-sev-snp", Source: "account"},
			programCheck: ProgramRequirement{Value: "required", Source: "default"},
		},
		"rules_at_seal with program_record revoked": {
			hardware:      HardwareRequirement{Value: "not_required", Source: "default"},
			programCheck:  ProgramRequirement{Value: "required", Source: "account"},
			programRecord: "revoked",
		},
	}
	withField, withProgramRecord := 0, 0
	for i, sample := range samples {
		entry := read.Events[i].Data.Entry
		if read.Events[i].Data.Kind != SignalRunSealed || !bytes.Equal(entry, sample.Record) {
			t.Fatalf("%s: the entry is not the bytes the server sent:\n%s", sample.Name, entry)
		}
		expected, known := wants[sample.Name]
		if !known {
			t.Fatalf("the vector holds a record this test does not know: %q", sample.Name)
		}
		if bytes.Contains(sample.Record, []byte(`"rules_at_seal"`)) != (expected != nil) {
			t.Fatalf("%s: the vector's record does not match its name", sample.Name)
		}

		// Every field the server sends is one the type names.
		type plainRunSealed RunSealedRecord
		strictDecode(t, entry, &plainRunSealed{})

		var record RunSealedRecord
		if decodeErr := json.Unmarshal(entry, &record); decodeErr != nil {
			t.Fatalf("%s: %v", sample.Name, decodeErr)
		}
		saved, marshalErr := json.Marshal(record)
		if marshalErr != nil {
			t.Fatal(marshalErr)
		}
		if compactJSON(t, saved) != compactJSON(t, sample.Record) || !bytes.Equal(record.sealed, sample.Record) {
			t.Fatalf("%s: the record does not keep the bytes the server sent", sample.Name)
		}
		if expected == nil {
			if record.RulesAtSeal != nil {
				t.Fatalf("%s: rules_at_seal read from an entry without one: %+v", sample.Name, record.RulesAtSeal)
			}
			continue
		}
		withField++
		got := record.RulesAtSeal
		if got == nil {
			t.Fatalf("%s: rules_at_seal is not read", sample.Name)
		}
		if got.Hardware != expected.hardware || got.ProgramCheck != expected.programCheck || got.ProgramRecord != expected.programRecord {
			t.Fatalf("%s: rules_at_seal = %+v", sample.Name, got)
		}
		if got.ProgramRecord != "" {
			withProgramRecord++
		}

		// Built in code, every field the entry holds is written back.
		sent, written := map[string]bool{}, map[string]bool{}
		fieldsOf(t, sample.Record, "", sent)
		fresh := record
		fresh.sealed = nil
		freshBytes, freshErr := json.Marshal(fresh)
		if freshErr != nil {
			t.Fatal(freshErr)
		}
		fieldsOf(t, freshBytes, "", written)
		for field := range sent {
			if !written[field] {
				t.Errorf("%s: field %s is not written back", sample.Name, field)
			}
		}
		if written["rules_at_seal.program_record"] != (expected.programRecord != "") {
			t.Errorf("%s: program_record written = %v", sample.Name, written["rules_at_seal.program_record"])
		}
	}
	if withField != 2 || withProgramRecord != 1 {
		t.Fatalf("the vector gave %d records with rules_at_seal and %d with program_record, want 2 and 1", withField, withProgramRecord)
	}
}
