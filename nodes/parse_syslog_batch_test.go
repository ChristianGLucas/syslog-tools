package nodes_test

import (
	"context"
	"strings"
	"testing"

	gen "christiangeorgelucas/syslog-tools/gen"
	"christiangeorgelucas/syslog-tools/nodes"
)

// TestParseSyslogBatch_MixedFormats decodes a batch containing an RFC 5424
// line, an RFC 3164 line, a malformed line, and a blank line — verifying
// per-line independence and correct aggregate counts.
func TestParseSyslogBatch_MixedFormats(t *testing.T) {
	ctx := context.Background()
	ax := newTestContext(t)
	text := strings.Join([]string{
		`<165>1 2003-10-11T22:14:15.003Z mymachine.example.com evntslog - ID47 - hello`,
		`<34>Oct 11 22:14:15 mymachine su: 'su root' failed for lonvick on /dev/pts/8`,
		`this is not a syslog line`,
		``,
	}, "\n")

	got, err := nodes.ParseSyslogBatch(ctx, ax, &gen.ParseSyslogBatchInput{Text: text})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !got.Ok {
		t.Fatalf("got ok=false, error=%v", got.Error)
	}
	// The blank line is skipped, not reported as an entry.
	if got.TotalLines != 3 {
		t.Errorf("TotalLines = %d, want 3", got.TotalLines)
	}
	if got.ParsedOk != 2 {
		t.Errorf("ParsedOk = %d, want 2", got.ParsedOk)
	}
	if got.ParseErrors != 1 {
		t.Errorf("ParseErrors = %d, want 1", got.ParseErrors)
	}
	if len(got.Entries) != 3 {
		t.Fatalf("len(Entries) = %d, want 3", len(got.Entries))
	}
	if got.Entries[0].LineNumber != 1 || got.Entries[0].Message.Format != "rfc5424" {
		t.Errorf("entry 0: LineNumber=%d Format=%q", got.Entries[0].LineNumber, got.Entries[0].Message.Format)
	}
	if got.Entries[1].LineNumber != 2 || got.Entries[1].Message.Format != "rfc3164" {
		t.Errorf("entry 1: LineNumber=%d Format=%q", got.Entries[1].LineNumber, got.Entries[1].Message.Format)
	}
	if got.Entries[2].LineNumber != 3 || got.Entries[2].Message.Ok {
		t.Errorf("entry 2: LineNumber=%d Ok=%v, want line 3 / ok=false", got.Entries[2].LineNumber, got.Entries[2].Message.Ok)
	}
}

// TestParseSyslogBatch_Empty checks the zero-input edge case.
func TestParseSyslogBatch_Empty(t *testing.T) {
	ctx := context.Background()
	ax := newTestContext(t)

	got, err := nodes.ParseSyslogBatch(ctx, ax, &gen.ParseSyslogBatchInput{Text: ""})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !got.Ok || len(got.Entries) != 0 {
		t.Errorf("got = %+v, want ok=true with no entries", got)
	}
}

// TestParseSyslogBatch_ManyLinesNoCrash confirms a large line count is
// processed whole rather than rejected — this package no longer caps
// line count itself, since the platform's ingress/transport and sandbox
// already bound request size and compute time.
func TestParseSyslogBatch_ManyLinesNoCrash(t *testing.T) {
	ctx := context.Background()
	ax := newTestContext(t)

	var sb strings.Builder
	for i := 0; i < 20001; i++ {
		sb.WriteString("x\n")
	}
	got, err := nodes.ParseSyslogBatch(ctx, ax, &gen.ParseSyslogBatchInput{Text: sb.String()})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !got.Ok {
		t.Fatalf("got ok=false, want ok=true (per-line failures do not fail the batch)")
	}
	if got.TotalLines != 20001 || got.ParseErrors != 20001 {
		t.Errorf("TotalLines=%d ParseErrors=%d, want 20001/20001 (each \"x\" line is not valid syslog)", got.TotalLines, got.ParseErrors)
	}
}

// TestParseSyslogBatch_LargeTextNoCrash confirms a large batch text is
// processed whole rather than rejected — this package no longer caps
// batch byte size itself.
func TestParseSyslogBatch_LargeTextNoCrash(t *testing.T) {
	ctx := context.Background()
	ax := newTestContext(t)

	huge := strings.Repeat("a", 600000)
	got, err := nodes.ParseSyslogBatch(ctx, ax, &gen.ParseSyslogBatchInput{Text: huge})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !got.Ok {
		t.Fatalf("got ok=false, want ok=true (per-line failures do not fail the batch)")
	}
	if got.TotalLines != 1 || got.ParseErrors != 1 {
		t.Errorf("TotalLines=%d ParseErrors=%d, want 1/1 (a single 600000-byte non-syslog line)", got.TotalLines, got.ParseErrors)
	}
}
