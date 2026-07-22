package nodes_test

import (
	"context"
	"testing"

	gen "christiangeorgelucas/syslog-tools/gen"
	"christiangeorgelucas/syslog-tools/nodes"
)

// TestListFacilitiesAndSeverities_Full is an independent-oracle test: the
// expected values are RFC 5427's and RFC 5424's own reference tables,
// quoted directly from the spec text, not derived from this package.
func TestListFacilitiesAndSeverities_Full(t *testing.T) {
	ctx := context.Background()
	ax := newTestContext(t)

	got, err := nodes.ListFacilitiesAndSeverities(ctx, ax, &gen.ListFacilitiesAndSeveritiesInput{})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !got.Ok {
		t.Fatalf("got ok=false, error=%v", got.Error)
	}
	if len(got.Facilities) != 24 {
		t.Fatalf("len(Facilities) = %d, want 24", len(got.Facilities))
	}
	if len(got.Severities) != 8 {
		t.Fatalf("len(Severities) = %d, want 8", len(got.Severities))
	}

	// Spot-check well-known entries against the RFC text.
	if got.Facilities[4].Number != 4 || got.Facilities[4].Keyword != "auth" {
		t.Errorf("Facilities[4] = %+v, want number=4 keyword=\"auth\"", got.Facilities[4])
	}
	if got.Facilities[16].Number != 16 || got.Facilities[16].Keyword != "local0" {
		t.Errorf("Facilities[16] = %+v, want number=16 keyword=\"local0\"", got.Facilities[16])
	}
	if got.Severities[0].Number != 0 || got.Severities[0].Level != "emergency" {
		t.Errorf("Severities[0] = %+v, want number=0 level=\"emergency\"", got.Severities[0])
	}
	if got.Severities[4].Number != 4 || got.Severities[4].Level != "warning" || got.Severities[4].ShortLevel != "warning" {
		t.Errorf("Severities[4] = %+v, want number=4 level/short=\"warning\"", got.Severities[4])
	}
	if got.Severities[6].ShortLevel != "info" {
		t.Errorf("Severities[6].ShortLevel = %q, want \"info\" (long level is \"informational\")", got.Severities[6].ShortLevel)
	}

	// Numbers must be in ascending, gap-free order (a caller may index by
	// position rather than searching by Number).
	for i, f := range got.Facilities {
		if int(f.Number) != i {
			t.Errorf("Facilities[%d].Number = %d, want %d", i, f.Number, i)
		}
	}
	for i, s := range got.Severities {
		if int(s.Number) != i {
			t.Errorf("Severities[%d].Number = %d, want %d", i, s.Number, i)
		}
	}
}

// TestListFacilitiesAndSeverities_CategoryFilter checks the category filter
// returns exactly one table.
func TestListFacilitiesAndSeverities_CategoryFilter(t *testing.T) {
	ctx := context.Background()
	ax := newTestContext(t)

	facOnly, err := nodes.ListFacilitiesAndSeverities(ctx, ax, &gen.ListFacilitiesAndSeveritiesInput{Category: "facility"})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !facOnly.Ok || len(facOnly.Facilities) != 24 || len(facOnly.Severities) != 0 {
		t.Errorf("category=facility: Facilities=%d Severities=%d", len(facOnly.Facilities), len(facOnly.Severities))
	}

	sevOnly, err := nodes.ListFacilitiesAndSeverities(ctx, ax, &gen.ListFacilitiesAndSeveritiesInput{Category: "severity"})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !sevOnly.Ok || len(sevOnly.Severities) != 8 || len(sevOnly.Facilities) != 0 {
		t.Errorf("category=severity: Facilities=%d Severities=%d", len(sevOnly.Facilities), len(sevOnly.Severities))
	}
}

// Error-path test.
func TestListFacilitiesAndSeverities_ErrorPath(t *testing.T) {
	ctx := context.Background()
	ax := newTestContext(t)

	got, err := nodes.ListFacilitiesAndSeverities(ctx, ax, &gen.ListFacilitiesAndSeveritiesInput{Category: "bogus"})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if got.Ok {
		t.Errorf("got ok=true for category=\"bogus\", want a structured error")
	}
	if got.Error == nil || got.Error.Code == "" {
		t.Errorf("expected a populated structured Error")
	}
}

// TestListFacilitiesAndSeverities_Deterministic invokes twice and checks
// for identical output (a claim implicit in this being a pure reference
// lookup, and one the underlying maps' randomized Go iteration order could
// silently violate if not sorted).
func TestListFacilitiesAndSeverities_Deterministic(t *testing.T) {
	ctx := context.Background()
	ax := newTestContext(t)

	a, err := nodes.ListFacilitiesAndSeverities(ctx, ax, &gen.ListFacilitiesAndSeveritiesInput{})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	b, err := nodes.ListFacilitiesAndSeverities(ctx, ax, &gen.ListFacilitiesAndSeveritiesInput{})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	for i := range a.Facilities {
		if a.Facilities[i].Number != b.Facilities[i].Number || a.Facilities[i].Keyword != b.Facilities[i].Keyword {
			t.Fatalf("non-deterministic Facilities ordering at index %d: %+v vs %+v", i, a.Facilities[i], b.Facilities[i])
		}
	}
}
