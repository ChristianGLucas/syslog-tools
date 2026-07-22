package nodes_test

import (
	"context"
	"testing"

	gen "christiangeorgelucas/syslog-tools/gen"
	"christiangeorgelucas/syslog-tools/nodes"
)

// TestParseRFC3164Message_ClassicExample uses the RFC 3164 section 5.4
// example message verbatim.
func TestParseRFC3164Message_ClassicExample(t *testing.T) {
	ctx := context.Background()
	ax := newTestContext(t)
	line := `<34>Oct 11 22:14:15 mymachine su: 'su root' failed for lonvick on /dev/pts/8`

	got, err := nodes.ParseRFC3164Message(ctx, ax, &gen.ParseRFC3164MessageInput{Line: line})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !got.Ok {
		t.Fatalf("got ok=false, error=%v", got.Error)
	}
	if got.Facility != 4 || got.FacilityName != "auth" {
		t.Errorf("Facility/FacilityName = %d/%q, want 4/\"auth\"", got.Facility, got.FacilityName)
	}
	if got.Severity != 2 || got.SeverityName != "critical" {
		t.Errorf("Severity/SeverityName = %d/%q, want 2/\"critical\"", got.Severity, got.SeverityName)
	}
	if got.Hostname != "mymachine" {
		t.Errorf("Hostname = %q", got.Hostname)
	}
	if got.AppName != "su" {
		t.Errorf("AppName = %q", got.AppName)
	}
	if got.ProcId != "" {
		t.Errorf("ProcId = %q, want empty (no bracketed pid in this example)", got.ProcId)
	}
	if got.Message != "'su root' failed for lonvick on /dev/pts/8" {
		t.Errorf("Message = %q", got.Message)
	}
}

// TestParseRFC3164Message_YearHint verifies the year field's documented
// contract: 0 (default) leaves `timestamp` empty; a supplied year
// normalizes it to a full RFC 3339 instant with exactly that year.
func TestParseRFC3164Message_YearHint(t *testing.T) {
	ctx := context.Background()
	ax := newTestContext(t)
	line := `<34>Oct 11 22:14:15 mymachine su: hello`

	withoutYear, err := nodes.ParseRFC3164Message(ctx, ax, &gen.ParseRFC3164MessageInput{Line: line})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !withoutYear.Ok {
		t.Fatalf("got ok=false, error=%v", withoutYear.Error)
	}
	if withoutYear.HasTimestamp {
		t.Errorf("HasTimestamp = true without a year hint, want false")
	}
	if withoutYear.TimestampRaw != "Oct 11 22:14:15" {
		t.Errorf("TimestampRaw = %q, want \"Oct 11 22:14:15\"", withoutYear.TimestampRaw)
	}

	withYear, err := nodes.ParseRFC3164Message(ctx, ax, &gen.ParseRFC3164MessageInput{Line: line, Year: 2026})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !withYear.Ok {
		t.Fatalf("got ok=false, error=%v", withYear.Error)
	}
	if !withYear.HasTimestamp {
		t.Fatalf("HasTimestamp = false with year=2026, want true")
	}
	want := "2026-10-11T22:14:15Z"
	if withYear.Timestamp != want {
		t.Errorf("Timestamp = %q, want %q", withYear.Timestamp, want)
	}
}

// TestParseRFC3164Message_NoTag exercises the (valid) shape where there is
// no "TAG:" component before the message.
func TestParseRFC3164Message_NoTag(t *testing.T) {
	ctx := context.Background()
	ax := newTestContext(t)
	line := `<13>Feb  5 17:32:18 10.0.0.99 Use the BFG!`

	got, err := nodes.ParseRFC3164Message(ctx, ax, &gen.ParseRFC3164MessageInput{Line: line})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !got.Ok {
		t.Fatalf("got ok=false, error=%v", got.Error)
	}
	if got.Hostname != "10.0.0.99" {
		t.Errorf("Hostname = %q", got.Hostname)
	}
	if got.AppName != "" {
		t.Errorf("AppName = %q, want empty", got.AppName)
	}
	if got.Message != "Use the BFG!" {
		t.Errorf("Message = %q", got.Message)
	}
}

// Error-path test.
func TestParseRFC3164Message_ErrorPath(t *testing.T) {
	ctx := context.Background()
	ax := newTestContext(t)

	cases := []string{"", "totally not a syslog line"}
	for _, in := range cases {
		got, err := nodes.ParseRFC3164Message(ctx, ax, &gen.ParseRFC3164MessageInput{Line: in})
		if err != nil {
			t.Fatalf("input %q: unexpected transport error: %v", in, err)
		}
		if got.Ok {
			t.Errorf("input %q: got ok=true, want a structured error", in)
		}
	}

	// An out-of-range year must be rejected explicitly, not silently
	// truncated or wrapped into a bogus timestamp.
	got, err := nodes.ParseRFC3164Message(ctx, ax, &gen.ParseRFC3164MessageInput{
		Line: `<34>Oct 11 22:14:15 mymachine su: hello`,
		Year: 20260,
	})
	if err != nil {
		t.Fatalf("unexpected transport error: %v", err)
	}
	if got.Ok {
		t.Errorf("got ok=true for year=20260, want INVALID_INPUT")
	}
}
