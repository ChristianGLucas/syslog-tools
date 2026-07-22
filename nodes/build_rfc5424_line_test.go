package nodes_test

import (
	"context"
	"testing"

	gen "christiangeorgelucas/syslog-tools/gen"
	"christiangeorgelucas/syslog-tools/nodes"
)

// TestBuildRFC5424Line_Golden pins the exact wire format the wrapped
// builder produces for a full set of fields (verified independently by
// invoking the library directly before writing this assertion).
func TestBuildRFC5424Line_Golden(t *testing.T) {
	ctx := context.Background()
	ax := newTestContext(t)

	got, err := nodes.BuildRFC5424Line(ctx, ax, &gen.BuildRFC5424LineInput{
		Facility:  20,
		Severity:  5,
		Timestamp: "2026-07-22T22:14:15.003Z",
		Hostname:  "host1",
		AppName:   "myapp",
		ProcId:    "1234",
		MsgId:     "ID47",
		StructuredData: []*gen.StructuredDataElement{
			{Id: "ex@32473", Params: map[string]string{"iut": "3"}},
		},
		Message: "An event occurred",
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !got.Ok {
		t.Fatalf("got ok=false, error=%v", got.Error)
	}
	want := `<165>1 2026-07-22T22:14:15.003Z host1 myapp 1234 ID47 [ex@32473 iut="3"] An event occurred`
	if got.Line != want {
		t.Errorf("Line = %q, want %q", got.Line, want)
	}
}

// TestBuildRFC5424Line_NilvaluesWhenEmpty checks the RFC 5424 NILVALUE
// ("-") convention is emitted for every unset optional field.
func TestBuildRFC5424Line_NilvaluesWhenEmpty(t *testing.T) {
	ctx := context.Background()
	ax := newTestContext(t)

	got, err := nodes.BuildRFC5424Line(ctx, ax, &gen.BuildRFC5424LineInput{Facility: 1, Severity: 6})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !got.Ok {
		t.Fatalf("got ok=false, error=%v", got.Error)
	}
	want := `<14>1 - - - - - -`
	if got.Line != want {
		t.Errorf("Line = %q, want %q", got.Line, want)
	}
}

// TestBuildRFC5424Line_RoundTripsThroughParse builds a line, parses it back
// with ParseRFC5424Message, and confirms every field survives the round
// trip — a self-consistency check (not a substitute for the independent-
// oracle golden test above, which pins the exact wire bytes).
func TestBuildRFC5424Line_RoundTripsThroughParse(t *testing.T) {
	ctx := context.Background()
	ax := newTestContext(t)

	built, err := nodes.BuildRFC5424Line(ctx, ax, &gen.BuildRFC5424LineInput{
		Facility:  16,
		Severity:  3,
		Hostname:  "web-01",
		AppName:   "checkout",
		ProcId:    "42",
		MsgId:     "ORD1",
		Message:   "payment declined",
		StructuredData: []*gen.StructuredDataElement{
			{Id: "order@12345", Params: map[string]string{"orderId": "A1", "amount": "9.99"}},
		},
	})
	if err != nil || !built.Ok {
		t.Fatalf("build failed: err=%v output=%+v", err, built)
	}

	parsed, err := nodes.ParseRFC5424Message(ctx, ax, &gen.ParseRFC5424MessageInput{Line: built.Line})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !parsed.Ok {
		t.Fatalf("re-parsing the built line failed: %v (line=%q)", parsed.Error, built.Line)
	}
	if parsed.Facility != 16 || parsed.Severity != 3 {
		t.Errorf("Facility/Severity = %d/%d, want 16/3", parsed.Facility, parsed.Severity)
	}
	if parsed.Hostname != "web-01" || parsed.AppName != "checkout" || parsed.ProcId != "42" || parsed.MsgId != "ORD1" {
		t.Errorf("fields = %q/%q/%q/%q", parsed.Hostname, parsed.AppName, parsed.ProcId, parsed.MsgId)
	}
	if parsed.Message != "payment declined" {
		t.Errorf("Message = %q", parsed.Message)
	}
	if len(parsed.StructuredData) != 1 || parsed.StructuredData[0].Params["orderId"] != "A1" || parsed.StructuredData[0].Params["amount"] != "9.99" {
		t.Errorf("StructuredData = %+v", parsed.StructuredData)
	}
}

// Error-path / grammar-rejection tests: a value the RFC 5424 grammar can't
// carry must be REPORTED, never silently dropped from the output line.
func TestBuildRFC5424Line_ErrorPath(t *testing.T) {
	ctx := context.Background()
	ax := newTestContext(t)

	cases := []struct {
		name  string
		input *gen.BuildRFC5424LineInput
	}{
		{"facility out of range", &gen.BuildRFC5424LineInput{Facility: 24, Severity: 0}},
		{"severity out of range", &gen.BuildRFC5424LineInput{Facility: 0, Severity: 8}},
		{"hostname has a space", &gen.BuildRFC5424LineInput{Facility: 0, Severity: 0, Hostname: "bad host"}},
		{"malformed timestamp", &gen.BuildRFC5424LineInput{Facility: 0, Severity: 0, Timestamp: "not-a-timestamp"}},
		{"message contains newline", &gen.BuildRFC5424LineInput{Facility: 0, Severity: 0, Message: "line1\nline2"}},
		{"sd-id contains '='", &gen.BuildRFC5424LineInput{Facility: 0, Severity: 0, StructuredData: []*gen.StructuredDataElement{{Id: "bad=id", Params: map[string]string{"a": "b"}}}}},
		{"duplicate sd-id", &gen.BuildRFC5424LineInput{Facility: 0, Severity: 0, StructuredData: []*gen.StructuredDataElement{{Id: "x", Params: map[string]string{"a": "1"}}, {Id: "x", Params: map[string]string{"a": "2"}}}}},
	}
	for _, c := range cases {
		got, err := nodes.BuildRFC5424Line(ctx, ax, c.input)
		if err != nil {
			t.Fatalf("%s: unexpected transport error: %v", c.name, err)
		}
		if got.Ok {
			t.Errorf("%s: got ok=true, want a structured error (line=%q)", c.name, got.Line)
		}
		if got.Error == nil || got.Error.Code == "" {
			t.Errorf("%s: expected a populated structured Error", c.name)
		}
	}
}

// A structured-data param VALUE containing characters the builder must
// escape ('"', '\', ']') should still produce a well-formed, re-parseable
// line — this is the library's own escaping, exercised end to end.
func TestBuildRFC5424Line_EscapesParamValues(t *testing.T) {
	ctx := context.Background()
	ax := newTestContext(t)

	built, err := nodes.BuildRFC5424Line(ctx, ax, &gen.BuildRFC5424LineInput{
		Facility: 1, Severity: 1,
		StructuredData: []*gen.StructuredDataElement{
			{Id: "x@1", Params: map[string]string{"note": `has "quotes" and ] bracket and \ backslash`}},
		},
	})
	if err != nil || !built.Ok {
		t.Fatalf("build failed: err=%v output=%+v", err, built)
	}

	parsed, err := nodes.ParseRFC5424Message(ctx, ax, &gen.ParseRFC5424MessageInput{Line: built.Line})
	if err != nil || !parsed.Ok {
		t.Fatalf("re-parsing the built line failed: err=%v parsed=%+v line=%q", err, parsed, built.Line)
	}
	if len(parsed.StructuredData) != 1 {
		t.Fatalf("len(StructuredData) = %d, want 1", len(parsed.StructuredData))
	}
	want := `has "quotes" and ] bracket and \ backslash`
	if got := parsed.StructuredData[0].Params["note"]; got != want {
		t.Errorf("round-tripped param value = %q, want %q", got, want)
	}
}
