package nodes_test

import (
	"context"
	"testing"

	gen "christiangeorgelucas/syslog-tools/gen"
	"christiangeorgelucas/syslog-tools/nodes"
)

// TestParseSyslogMessage_AutoDetectsRFC5424 uses RFC 5424 section 6.5's own
// Example 1 message verbatim — an independent oracle, since every expected
// field below is quoted or computed directly from the RFC text, not from
// this package.
func TestParseSyslogMessage_AutoDetectsRFC5424(t *testing.T) {
	ctx := context.Background()
	ax := newTestContext(t)
	line := `<165>1 2003-10-11T22:14:15.003Z mymachine.example.com evntslog - ID47 - An application event log entry`

	got, err := nodes.ParseSyslogMessage(ctx, ax, &gen.ParseSyslogMessageInput{Line: line})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !got.Ok {
		t.Fatalf("got ok=false, error=%v", got.Error)
	}
	if got.Format != "rfc5424" {
		t.Errorf("Format = %q, want \"rfc5424\"", got.Format)
	}
	if got.Facility != 20 || got.Severity != 5 {
		t.Errorf("Facility/Severity = %d/%d, want 20/5", got.Facility, got.Severity)
	}
	if got.Hostname != "mymachine.example.com" {
		t.Errorf("Hostname = %q", got.Hostname)
	}
	if got.AppName != "evntslog" {
		t.Errorf("AppName = %q", got.AppName)
	}
	if got.MsgId != "ID47" {
		t.Errorf("MsgId = %q", got.MsgId)
	}
	if !got.HasTimestamp || got.Timestamp != "2003-10-11T22:14:15.003Z" {
		t.Errorf("Timestamp = %q (has=%v), want 2003-10-11T22:14:15.003Z", got.Timestamp, got.HasTimestamp)
	}
	if got.Message != "An application event log entry" {
		t.Errorf("Message = %q", got.Message)
	}
}

// TestParseSyslogMessage_AutoDetectsRFC3164 uses the classic RFC 3164
// section 5.4 example message verbatim.
func TestParseSyslogMessage_AutoDetectsRFC3164(t *testing.T) {
	ctx := context.Background()
	ax := newTestContext(t)
	line := `<34>Oct 11 22:14:15 mymachine su: 'su root' failed for lonvick on /dev/pts/8`

	got, err := nodes.ParseSyslogMessage(ctx, ax, &gen.ParseSyslogMessageInput{Line: line})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !got.Ok {
		t.Fatalf("got ok=false, error=%v", got.Error)
	}
	if got.Format != "rfc3164" {
		t.Errorf("Format = %q, want \"rfc3164\"", got.Format)
	}
	if got.Facility != 4 || got.Severity != 2 {
		t.Errorf("Facility/Severity = %d/%d, want 4/2 (auth/critical)", got.Facility, got.Severity)
	}
	if got.Hostname != "mymachine" {
		t.Errorf("Hostname = %q", got.Hostname)
	}
	if got.AppName != "su" {
		t.Errorf("AppName = %q", got.AppName)
	}
	// RFC 3164 Stamp timestamps carry no year — this node has no way to
	// supply one, so the normalized `timestamp` must stay empty while the
	// re-rendered `timestamp_raw` still reflects the parsed components.
	if got.HasTimestamp {
		t.Errorf("HasTimestamp = true, want false (no year available)")
	}
	if got.TimestampRaw != "Oct 11 22:14:15" {
		t.Errorf("TimestampRaw = %q, want \"Oct 11 22:14:15\"", got.TimestampRaw)
	}
	if got.Message != "'su root' failed for lonvick on /dev/pts/8" {
		t.Errorf("Message = %q", got.Message)
	}
}

// Error-path test.
func TestParseSyslogMessage_ErrorPath(t *testing.T) {
	ctx := context.Background()
	ax := newTestContext(t)

	cases := []string{"", "not a syslog line at all", "<999>garbage"}
	for _, in := range cases {
		got, err := nodes.ParseSyslogMessage(ctx, ax, &gen.ParseSyslogMessageInput{Line: in})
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

// TestParseSyslogMessage_LargeMalformedLine confirms a large line that
// isn't a valid syslog message still fails cleanly (structured error, not
// a crash) — this package no longer caps line length itself, since the
// platform's ingress/transport already bounds request size.
func TestParseSyslogMessage_LargeMalformedLine(t *testing.T) {
	ctx := context.Background()
	ax := newTestContext(t)

	huge := make([]byte, 70000)
	for i := range huge {
		huge[i] = 'a'
	}
	got, err := nodes.ParseSyslogMessage(ctx, ax, &gen.ParseSyslogMessageInput{Line: string(huge)})
	if err != nil {
		t.Fatalf("unexpected transport error: %v", err)
	}
	if got.Ok {
		t.Fatalf("got ok=true for a 70000-byte non-syslog line, want a structured error")
	}
	if got.Error.Code != "INVALID_INPUT" {
		t.Errorf("Error.Code = %q, want INVALID_INPUT", got.Error.Code)
	}
}
