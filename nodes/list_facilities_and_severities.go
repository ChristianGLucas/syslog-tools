package nodes

import (
	"context"
	"sort"

	"github.com/leodido/go-syslog/v4/common"

	"christiangeorgelucas/syslog-tools/axiom"
	gen "christiangeorgelucas/syslog-tools/gen"
)

// ListFacilitiesAndSeverities returns the static reference tables — all 24
// RFC 5427 facility codes and all 8 syslog severity codes — every other
// node's facility/severity decoding draws from.
func ListFacilitiesAndSeverities(ctx context.Context, ax axiom.Context, input *gen.ListFacilitiesAndSeveritiesInput) (*gen.ListFacilitiesAndSeveritiesOutput, error) {
	category := input.GetCategory()
	if category != "" && category != "facility" && category != "severity" {
		return &gen.ListFacilitiesAndSeveritiesOutput{
			Ok:    false,
			Error: invalidInput("category must be \"\", \"facility\", or \"severity\", got %q", category),
		}, nil
	}

	out := &gen.ListFacilitiesAndSeveritiesOutput{Ok: true}

	if category == "" || category == "facility" {
		nums := make([]int, 0, len(common.FacilityKeywords))
		for n := range common.FacilityKeywords {
			nums = append(nums, int(n))
		}
		sort.Ints(nums)
		for _, n := range nums {
			f := uint8(n)
			out.Facilities = append(out.Facilities, &gen.FacilityInfo{
				Number:      int32(n),
				Keyword:     common.FacilityKeywords[f],
				Description: common.Facility[f],
			})
		}
	}

	if category == "" || category == "severity" {
		nums := make([]int, 0, len(common.SeverityLevels))
		for n := range common.SeverityLevels {
			nums = append(nums, int(n))
		}
		sort.Ints(nums)
		for _, n := range nums {
			s := uint8(n)
			out.Severities = append(out.Severities, &gen.SeverityInfo{
				Number:      int32(n),
				Level:       common.SeverityLevels[s],
				ShortLevel:  common.SeverityLevelsShort[s],
				Description: common.SeverityMessages[s],
			})
		}
	}

	return out, nil
}
