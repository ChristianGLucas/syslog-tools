package nodes_test

import (
	"context"
	"testing"

	gen "christiangeorgelucas/syslog-tools/gen"
	"christiangeorgelucas/syslog-tools/nodes"
)

// TestParseRFC5424Message_StructuredData uses RFC 5424 section 6.5's
// Example 2 (with STRUCTURED-DATA) verbatim.
func TestParseRFC5424Message_StructuredData(t *testing.T) {
	ctx := context.Background()
	ax := newTestContext(t)
	line := `<165>1 2003-10-11T22:14:15.003Z mymachine.example.com evntslog - ID47 [exampleSDID@32473 iut="3" eventSource="Application" eventID="1011"] An application event log entry`

	got, err := nodes.ParseRFC5424Message(ctx, ax, &gen.ParseRFC5424MessageInput{Line: line})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !got.Ok {
		t.Fatalf("got ok=false, error=%v", got.Error)
	}
	if got.Version != 1 {
		t.Errorf("Version = %d, want 1", got.Version)
	}
	if len(got.StructuredData) != 1 {
		t.Fatalf("len(StructuredData) = %d, want 1", len(got.StructuredData))
	}
	sd := got.StructuredData[0]
	if sd.Id != "exampleSDID@32473" {
		t.Errorf("SD Id = %q", sd.Id)
	}
	want := map[string]string{"iut": "3", "eventSource": "Application", "eventID": "1011"}
	if len(sd.Params) != len(want) {
		t.Fatalf("len(Params) = %d, want %d", len(sd.Params), len(want))
	}
	for k, v := range want {
		if sd.Params[k] != v {
			t.Errorf("Params[%q] = %q, want %q", k, sd.Params[k], v)
		}
	}
}

// TestParseRFC5424Message_NoStructuredData uses RFC 5424 section 6.5's
// Example 3 (NILVALUE structured data, no MSGID) verbatim.
func TestParseRFC5424Message_NoStructuredData(t *testing.T) {
	ctx := context.Background()
	ax := newTestContext(t)
	line := `<165>1 2003-08-24T05:14:15.000003-07:00 192.0.2.1 myproc 8710 - - It's time to make the do-nuts.`

	got, err := nodes.ParseRFC5424Message(ctx, ax, &gen.ParseRFC5424MessageInput{Line: line})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !got.Ok {
		t.Fatalf("got ok=false, error=%v", got.Error)
	}
	if got.Hostname != "192.0.2.1" {
		t.Errorf("Hostname = %q", got.Hostname)
	}
	if got.AppName != "myproc" {
		t.Errorf("AppName = %q", got.AppName)
	}
	if got.ProcId != "8710" {
		t.Errorf("ProcId = %q", got.ProcId)
	}
	if got.MsgId != "" {
		t.Errorf("MsgId = %q, want empty (NILVALUE)", got.MsgId)
	}
	if len(got.StructuredData) != 0 {
		t.Errorf("len(StructuredData) = %d, want 0", len(got.StructuredData))
	}
	if got.Message != "It's time to make the do-nuts." {
		t.Errorf("Message = %q", got.Message)
	}
	if !got.HasTimestamp || got.Timestamp != "2003-08-24T05:14:15.000003-07:00" {
		t.Errorf("Timestamp = %q (has=%v)", got.Timestamp, got.HasTimestamp)
	}
}

// TestParseRFC5424Message_OptionalPriority exercises the optional_priority
// flag against a message that omits "<PRI>" entirely.
func TestParseRFC5424Message_OptionalPriority(t *testing.T) {
	ctx := context.Background()
	ax := newTestContext(t)
	line := `1 2003-10-11T22:14:15.003Z host app - - - hi there`

	// Without the flag: rejected.
	got, err := nodes.ParseRFC5424Message(ctx, ax, &gen.ParseRFC5424MessageInput{Line: line})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if got.Ok {
		t.Fatalf("got ok=true without optional_priority for a PRI-less message")
	}

	// With the flag: accepted, and has_priority is false.
	got2, err := nodes.ParseRFC5424Message(ctx, ax, &gen.ParseRFC5424MessageInput{Line: line, OptionalPriority: true})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !got2.Ok {
		t.Fatalf("got ok=false with optional_priority set, error=%v", got2.Error)
	}
	if got2.HasPriority {
		t.Errorf("HasPriority = true, want false for a PRI-less message")
	}
	if got2.Hostname != "host" || got2.AppName != "app" {
		t.Errorf("Hostname/AppName = %q/%q", got2.Hostname, got2.AppName)
	}
}

// Error-path test: malformed input must yield a structured error, not a crash.
func TestParseRFC5424Message_ErrorPath(t *testing.T) {
	ctx := context.Background()
	ax := newTestContext(t)

	cases := []string{"", "not a syslog line", "<34>Oct 11 22:14:15 mymachine su: rfc3164 not rfc5424"}
	for _, in := range cases {
		got, err := nodes.ParseRFC5424Message(ctx, ax, &gen.ParseRFC5424MessageInput{Line: in})
		if err != nil {
			t.Fatalf("input %q: unexpected transport error: %v", in, err)
		}
		if got.Ok {
			t.Errorf("input %q: got ok=true, want a structured error", in)
		}
		if got.Error == nil || got.Error.Code == "" {
			t.Errorf("input %q: expected a populated structured Error", in)
		}
	}
}

// TestParseRFC5424Message_BestEffort verifies best_effort recovers the
// fields collected before the parse error, while still reporting ok=false.
func TestParseRFC5424Message_BestEffort(t *testing.T) {
	ctx := context.Background()
	ax := newTestContext(t)
	// VERSION and PRI only, then a truncated/invalid timestamp field.
	line := `<1>1 A - - - - - -`

	got, err := nodes.ParseRFC5424Message(ctx, ax, &gen.ParseRFC5424MessageInput{Line: line, BestEffort: true})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if got.Ok {
		t.Fatalf("got ok=true for an invalid timestamp even under best_effort")
	}
	if got.Error == nil {
		t.Fatalf("expected a populated Error even under best_effort recovery")
	}
	if got.Version != 1 {
		t.Errorf("Version = %d, want 1 (best-effort should recover the fields parsed before the failure)", got.Version)
	}
	if !got.HasPriority || got.Priority != 1 {
		t.Errorf("HasPriority/Priority = %v/%d, want true/1", got.HasPriority, got.Priority)
	}
}
