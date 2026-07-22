package nodes

import (
	"context"

	"christiangeorgelucas/syslog-tools/axiom"
	gen "christiangeorgelucas/syslog-tools/gen"
)

// DecodePriority decodes a syslog PRI value (a bare number, a "<NNN>"
// prefix, or a full line beginning with one) into its facility and
// severity, both as a number and as a name.
func DecodePriority(ctx context.Context, ax axiom.Context, input *gen.DecodePriorityInput) (*gen.DecodePriorityOutput, error) {
	pri, errOutVal := decodePriorityText(input.GetInput())
	if errOutVal != nil {
		return &gen.DecodePriorityOutput{Ok: false, Error: errOutVal}, nil
	}
	facility, facilityName, severity, severityName := facilitySeverityFromPriority(pri)
	return &gen.DecodePriorityOutput{
		Ok:           true,
		Priority:     int32(pri),
		Facility:     facility,
		FacilityName: facilityName,
		Severity:     severity,
		SeverityName: severityName,
	}, nil
}
