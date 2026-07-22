package nodes_test

import (
	"context"
	"testing"

	gen "christiangeorgelucas/syslog-tools/gen"
	"christiangeorgelucas/syslog-tools/nodes"
)

// TestDecodePriority_KnownValue is an independent-oracle test: RFC 5424
// section 4.1 gives PRI 165 as its own worked example — "Facility=20 (local
// use 4)... Severity=5 (Notice)" — a value computed from the spec's text,
// not derived from this package's implementation.
func TestDecodePriority_KnownValue(t *testing.T) {
	ctx := context.Background()
	ax := newTestContext(t)

	for _, form := range []string{"165", "<165>", "<165>1 2026-07-22T22:14:15Z host app - - - hi"} {
		got, err := nodes.DecodePriority(ctx, ax, &gen.DecodePriorityInput{Input: form})
		if err != nil {
			t.Fatalf("form %q: unexpected error: %v", form, err)
		}
		if !got.Ok {
			t.Fatalf("form %q: got ok=false, error=%v", form, got.Error)
		}
		if got.Priority != 165 {
			t.Errorf("form %q: Priority = %d, want 165", form, got.Priority)
		}
		if got.Facility != 20 || got.FacilityName != "local4" {
			t.Errorf("form %q: Facility = %d/%q, want 20/\"local4\"", form, got.Facility, got.FacilityName)
		}
		if got.Severity != 5 || got.SeverityName != "notice" {
			t.Errorf("form %q: Severity = %d/%q, want 5/\"notice\"", form, got.Severity, got.SeverityName)
		}
	}
}

// A second, independently hand-computed known value: PRI 34 = facility 4
// (auth) * 8 + severity 2 (critical) — the classic RFC 3164 example's PRI.
func TestDecodePriority_SecondKnownValue(t *testing.T) {
	ctx := context.Background()
	ax := newTestContext(t)

	got, err := nodes.DecodePriority(ctx, ax, &gen.DecodePriorityInput{Input: "<34>"})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !got.Ok {
		t.Fatalf("got ok=false, error=%v", got.Error)
	}
	if got.Facility != 4 || got.FacilityName != "auth" {
		t.Errorf("Facility = %d/%q, want 4/\"auth\"", got.Facility, got.FacilityName)
	}
	if got.Severity != 2 || got.SeverityName != "critical" {
		t.Errorf("Severity = %d/%q, want 2/\"critical\"", got.Severity, got.SeverityName)
	}
}

// Error-path test: malformed input must yield a structured error, not a
// crash or a fabricated value.
func TestDecodePriority_ErrorPath(t *testing.T) {
	ctx := context.Background()
	ax := newTestContext(t)

	cases := []string{"", "192", "-1", "abc", "<abc>", "<165", "999999999999999999999"}
	for _, in := range cases {
		got, err := nodes.DecodePriority(ctx, ax, &gen.DecodePriorityInput{Input: in})
		if err != nil {
			t.Fatalf("input %q: unexpected transport error: %v", in, err)
		}
		if got.Ok {
			t.Errorf("input %q: got ok=true, want a structured error", in)
		}
		if got.Error == nil || got.Error.Code == "" {
			t.Errorf("input %q: expected a populated structured Error, got %v", in, got.Error)
		}
	}
}
