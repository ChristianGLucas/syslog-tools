package nodes_test

import (
	"context"
	"testing"

	gen "christiangeorgelucas/syslog-tools/gen"
	"christiangeorgelucas/syslog-tools/nodes"
)

// TestParseFramedSyslogStream_OctetCounting decodes an RFC 5425
// octet-counting-framed stream carrying two RFC 5424 messages — the exact
// byte sequence used by the wrapped library's own example test, an
// independent fixture (verified by direct invocation of the library before
// writing this assertion).
func TestParseFramedSyslogStream_OctetCounting(t *testing.T) {
	ctx := context.Background()
	ax := newTestContext(t)
	data := "48 <1>1 2003-10-11T22:14:15.003Z host.local - - - -25 <3>1 - host.local - - - -"

	got, err := nodes.ParseFramedSyslogStream(ctx, ax, &gen.ParseFramedSyslogStreamInput{
		Data:    []byte(data),
		Framing: "octet_counting",
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !got.Ok {
		t.Fatalf("got ok=false, error=%v", got.Error)
	}
	if len(got.Messages) != 2 {
		t.Fatalf("len(Messages) = %d, want 2", len(got.Messages))
	}
	if !got.Messages[0].Ok || got.Messages[0].Format != "rfc5424" || got.Messages[0].Priority != 1 {
		t.Errorf("message 0 = %+v", got.Messages[0])
	}
	if !got.Messages[0].HasTimestamp || got.Messages[0].Hostname != "host.local" {
		t.Errorf("message 0 fields: hasTimestamp=%v hostname=%q", got.Messages[0].HasTimestamp, got.Messages[0].Hostname)
	}
	if !got.Messages[1].Ok || got.Messages[1].Priority != 3 || got.Messages[1].Hostname != "host.local" {
		t.Errorf("message 1 = %+v", got.Messages[1])
	}
}

// TestParseFramedSyslogStream_NonTransparent decodes two LF-trailer-framed
// RFC 3164 messages.
func TestParseFramedSyslogStream_NonTransparent(t *testing.T) {
	ctx := context.Background()
	ax := newTestContext(t)
	data := "<34>Oct 11 22:14:15 host1 app: hello world\n<13>Feb  5 17:32:18 host2 another message\n"

	got, err := nodes.ParseFramedSyslogStream(ctx, ax, &gen.ParseFramedSyslogStreamInput{
		Data:    []byte(data),
		Framing: "non_transparent",
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !got.Ok {
		t.Fatalf("got ok=false, error=%v", got.Error)
	}
	if len(got.Messages) != 2 {
		t.Fatalf("len(Messages) = %d, want 2", len(got.Messages))
	}
	if !got.Messages[0].Ok || got.Messages[0].Format != "rfc3164" || got.Messages[0].Hostname != "host1" {
		t.Errorf("message 0 = %+v", got.Messages[0])
	}
	if !got.Messages[1].Ok || got.Messages[1].Hostname != "host2" {
		t.Errorf("message 1 = %+v", got.Messages[1])
	}
}

// TestParseFramedSyslogStream_ExplicitFormat pins message_format="rfc3164"
// against non-transparent framing.
func TestParseFramedSyslogStream_ExplicitFormat(t *testing.T) {
	ctx := context.Background()
	ax := newTestContext(t)
	data := "<34>Oct 11 22:14:15 host1 app: hello\n"

	got, err := nodes.ParseFramedSyslogStream(ctx, ax, &gen.ParseFramedSyslogStreamInput{
		Data:          []byte(data),
		Framing:       "non_transparent",
		MessageFormat: "rfc3164",
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !got.Ok || len(got.Messages) != 1 || got.Messages[0].Format != "rfc3164" {
		t.Errorf("got = %+v", got)
	}
}

// Error-path tests: empty input, an unrecognized framing value (which must
// never be silently guessed — see the node's doc comment), and an
// oversized payload.
func TestParseFramedSyslogStream_ErrorPath(t *testing.T) {
	ctx := context.Background()
	ax := newTestContext(t)

	got, err := nodes.ParseFramedSyslogStream(ctx, ax, &gen.ParseFramedSyslogStreamInput{Data: nil, Framing: "octet_counting"})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if got.Ok {
		t.Errorf("empty data: got ok=true, want a structured error")
	}

	got2, err := nodes.ParseFramedSyslogStream(ctx, ax, &gen.ParseFramedSyslogStreamInput{Data: []byte("x"), Framing: ""})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if got2.Ok {
		t.Errorf("empty framing: got ok=true, want a structured error")
	}

	got3, err := nodes.ParseFramedSyslogStream(ctx, ax, &gen.ParseFramedSyslogStreamInput{Data: []byte("x"), Framing: "bogus"})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if got3.Ok {
		t.Errorf("bogus framing: got ok=true, want a structured error")
	}

	// This package no longer caps stream byte size itself — the platform's
	// ingress/transport already bounds request size. A large malformed
	// stream must still be handled cleanly (no crash), not rejected by a
	// self-imposed size guard.
	huge := make([]byte, 600000)
	got4, err := nodes.ParseFramedSyslogStream(ctx, ax, &gen.ParseFramedSyslogStreamInput{Data: huge, Framing: "octet_counting"})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !got4.Ok {
		t.Errorf("large data: got ok=false (%v), want ok=true (a malformed frame is reported per-message, not as a batch failure)", got4.Error)
	}
}

// TestParseFramedSyslogStream_MalformedFrame checks that a frame the
// grammar can't parse is reported as a failed message, not a crash and not
// a silently-dropped entry.
func TestParseFramedSyslogStream_MalformedFrame(t *testing.T) {
	ctx := context.Background()
	ax := newTestContext(t)
	data := "5 nope!"

	got, err := nodes.ParseFramedSyslogStream(ctx, ax, &gen.ParseFramedSyslogStreamInput{
		Data:    []byte(data),
		Framing: "octet_counting",
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !got.Ok {
		t.Fatalf("got ok=false at the stream level, error=%v (a per-frame parse failure should surface as a failed message entry)", got.Error)
	}
	if len(got.Messages) != 1 || got.Messages[0].Ok {
		t.Errorf("got Messages=%+v, want exactly one failed entry", got.Messages)
	}
}
