// Package nodes implements the christiangeorgelucas/syslog-tools node
// handlers. This file holds shared helpers: size bounds, panic-safe parser
// invocation, PRI decoding, and conversion from the wrapped
// github.com/leodido/go-syslog/v4 message types into this package's
// canonical gen.SyslogMessage envelope.
package nodes

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	syslog "github.com/leodido/go-syslog/v4"
	"github.com/leodido/go-syslog/v4/common"
	"github.com/leodido/go-syslog/v4/rfc3164"
	"github.com/leodido/go-syslog/v4/rfc5424"

	gen "christiangeorgelucas/syslog-tools/gen"
)

// Size/count bounds — enforced up front, before any parsing, so a caller
// gets a structured TOO_LARGE error instead of the node doing unbounded
// work. Chosen well under Axiom's ~1MiB deployed-ingress cap.
const (
	maxLineBytes     = 64 * 1024        // a single syslog message
	maxBatchBytes    = 512 * 1024       // ParseSyslogBatch total input
	maxBatchLines    = 20000            // ParseSyslogBatch line count
	maxStreamBytes   = 512 * 1024       // ParseFramedSyslogStream total input
	maxBuiltMsgBytes = 32 * 1024        // BuildRFC5424Line message field
	maxHostnameBytes = 255              // RFC 5424 HOSTNAME
	maxAppNameBytes  = 48               // RFC 5424 APP-NAME
	maxProcIDBytes   = 128              // RFC 5424 PROCID
	maxMsgIDBytes    = 32               // RFC 5424 MSGID
	maxSDIDBytes     = 32               // RFC 5424 SD-ID / PARAM-NAME
	maxDecodeInputSz = 256              // DecodePriority input
)

func errOut(code, msg string) *gen.Error {
	return &gen.Error{Code: code, Message: msg}
}

func invalidInput(format string, args ...any) *gen.Error {
	return errOut("INVALID_INPUT", fmt.Sprintf(format, args...))
}

func tooLarge(format string, args ...any) *gen.Error {
	return errOut("TOO_LARGE", fmt.Sprintf(format, args...))
}

func internalErr(format string, args ...any) *gen.Error {
	return errOut("INTERNAL", fmt.Sprintf(format, args...))
}

// safeCall recovers from a panic inside fn (a defensive guard against an
// unexpected fault deep in the wrapped parser's generated state machine on
// pathological input) and reports it as a structured INTERNAL error instead
// of letting it crash the node / leak a raw stack trace to the caller.
func safeCall(fn func() *gen.Error) (errOutVal *gen.Error) {
	defer func() {
		if r := recover(); r != nil {
			errOutVal = internalErr("wrapped parser panicked: %v", r)
		}
	}()
	return fn()
}

// decodePriorityText extracts a PRI number from a bare integer, a
// "<NNN>" prefix, or a full syslog line beginning with one.
func decodePriorityText(input string) (int, *gen.Error) {
	s := strings.TrimSpace(input)
	if s == "" {
		return 0, invalidInput("input is empty")
	}
	if len(s) > maxDecodeInputSz {
		return 0, tooLarge("input exceeds %d bytes", maxDecodeInputSz)
	}
	var numText string
	if strings.HasPrefix(s, "<") {
		end := strings.IndexByte(s, '>')
		if end < 0 {
			return 0, invalidInput("unterminated '<' prefix, no closing '>' found")
		}
		numText = s[1:end]
	} else {
		numText = s
	}
	numText = strings.TrimSpace(numText)
	if numText == "" {
		return 0, invalidInput("no digits found in PRI prefix")
	}
	for _, c := range numText {
		if c < '0' || c > '9' {
			return 0, invalidInput("PRI %q is not a plain non-negative integer", numText)
		}
	}
	n, err := strconv.Atoi(numText)
	if err != nil || n < 0 || n > 191 {
		return 0, invalidInput("PRI %q is out of range [0, 191]", numText)
	}
	return n, nil
}

// facilitySeverityFromPriority computes facility/severity number+name from
// a validated PRI value using the wrapped library's own reference tables
// (common.FacilityKeywords / common.SeverityLevels) rather than
// reimplementing the mapping.
func facilitySeverityFromPriority(pri int) (facility int32, facilityName string, severity int32, severityName string) {
	f := uint8(pri / 8)
	sv := uint8(pri % 8)
	facility = int32(f)
	severity = int32(sv)
	facilityName = common.FacilityKeywords[f]
	severityName = common.SeverityLevels[sv]
	return
}

// fromRFC5424 converts a parsed *rfc5424.SyslogMessage into the canonical
// envelope. Structured-data elements are emitted sorted by SD-ID for
// deterministic output (Go map iteration order is randomized).
func fromRFC5424(m *rfc5424.SyslogMessage, raw string) *gen.SyslogMessage {
	out := &gen.SyslogMessage{
		Ok:      true,
		Raw:     raw,
		Format:  "rfc5424",
		Version: int32(m.Version),
	}
	if m.Priority != nil {
		out.HasPriority = true
		out.Priority = int32(*m.Priority)
		if m.Facility != nil {
			out.Facility = int32(*m.Facility)
		}
		if m.Severity != nil {
			out.Severity = int32(*m.Severity)
		}
		if lvl := m.FacilityLevel(); lvl != nil {
			out.FacilityName = *lvl
		}
		if lvl := m.SeverityLevel(); lvl != nil {
			out.SeverityName = *lvl
		}
	}
	if m.Timestamp != nil {
		out.HasTimestamp = true
		out.Timestamp = m.Timestamp.Format(time.RFC3339Nano)
		// RFC 5424's wire timestamp is already RFC 3339 — no separate raw
		// rendering to recover, so this mirrors the normalized value.
		out.TimestampRaw = out.Timestamp
	}
	if m.Hostname != nil {
		out.Hostname = *m.Hostname
	}
	if m.Appname != nil {
		out.AppName = *m.Appname
	}
	if m.ProcID != nil {
		out.ProcId = *m.ProcID
	}
	if m.MsgID != nil {
		out.MsgId = *m.MsgID
	}
	if m.StructuredData != nil {
		ids := make([]string, 0, len(*m.StructuredData))
		for id := range *m.StructuredData {
			ids = append(ids, id)
		}
		sort.Strings(ids)
		for _, id := range ids {
			params := (*m.StructuredData)[id]
			names := make([]string, 0, len(params))
			for name := range params {
				names = append(names, name)
			}
			sort.Strings(names)
			p := make(map[string]string, len(params))
			for _, name := range names {
				p[name] = params[name]
			}
			out.StructuredData = append(out.StructuredData, &gen.StructuredDataElement{Id: id, Params: p})
		}
	}
	if m.Message != nil {
		out.Message = *m.Message
	}
	return out
}

// fromRFC3164 converts a parsed *rfc3164.SyslogMessage into the canonical
// envelope. A Stamp-format RFC 3164 timestamp carries no year; the wrapped
// library represents "no year available" as Go's zero year (year 0) on the
// parsed time.Time (year 0 plus a WithYear(N) offset lands on year N — see
// rfc3164Options), so year 0 there is the reliable, parser-verified signal
// that `timestamp` cannot be populated — independent of which option flags
// were passed, since only the matched grammar branch (Stamp vs RFC 3339)
// determines whether a year was actually available for this message.
func fromRFC3164(m *rfc3164.SyslogMessage, raw string) *gen.SyslogMessage {
	out := &gen.SyslogMessage{
		Ok:     true,
		Raw:    raw,
		Format: "rfc3164",
	}
	if m.Priority != nil {
		out.HasPriority = true
		out.Priority = int32(*m.Priority)
		if m.Facility != nil {
			out.Facility = int32(*m.Facility)
		}
		if m.Severity != nil {
			out.Severity = int32(*m.Severity)
		}
		if lvl := m.FacilityLevel(); lvl != nil {
			out.FacilityName = *lvl
		}
		if lvl := m.SeverityLevel(); lvl != nil {
			out.SeverityName = *lvl
		}
	}
	if m.Timestamp != nil {
		// The traditional Stamp-format rendering, reconstructed from the
		// parsed month/day/hour/min/sec — reproduces a standard-compliant
		// RFC 3164 source's original text byte-for-byte, independent of
		// which year (if any) was applied.
		out.TimestampRaw = m.Timestamp.Format(time.Stamp)
		if m.Timestamp.Year() != 0 {
			out.HasTimestamp = true
			out.Timestamp = m.Timestamp.Format(time.RFC3339Nano)
		}
	}
	if m.Hostname != nil {
		out.Hostname = *m.Hostname
	}
	if m.Appname != nil {
		out.AppName = *m.Appname
	}
	if m.ProcID != nil {
		out.ProcId = *m.ProcID
	}
	if m.Message != nil {
		out.Message = *m.Message
	}
	return out
}

func failMessage(raw string, e *gen.Error) *gen.SyslogMessage {
	return &gen.SyslogMessage{Ok: false, Raw: raw, Error: e}
}

// rfc5424Options builds the wrapped parser's option list from an
// *gen.ParseRFC5424MessageInput's flag fields.
func rfc5424Options(optionalPriority, bestEffort, compliantMsg bool) []syslog.MachineOption {
	var opts []syslog.MachineOption
	if optionalPriority {
		opts = append(opts, rfc5424.WithOptionalPriority())
	}
	if bestEffort {
		opts = append(opts, rfc5424.WithBestEffort())
	}
	if compliantMsg {
		opts = append(opts, rfc5424.WithCompliantMsg())
	}
	return opts
}

// rfc3164Options builds the wrapped parser's option list from an
// *gen.ParseRFC3164MessageInput's flag/year fields. Whether the resulting
// timestamp actually carries a known year is NOT decided here — it depends
// on which grammar branch the specific message matched at parse time, so
// fromRFC3164 decides it from the parsed time.Time itself (year 0 means
// unknown; see fromRFC3164).
func rfc3164Options(year int32, optionalPriority, bestEffort, rfc3339Timestamps, lenientDay bool) []syslog.MachineOption {
	var opts []syslog.MachineOption
	if year != 0 {
		opts = append(opts, rfc3164.WithYear(rfc3164.Year{YYYY: int(year)}))
	}
	if optionalPriority {
		opts = append(opts, rfc3164.WithOptionalPriority())
	}
	if bestEffort {
		opts = append(opts, rfc3164.WithBestEffort())
	}
	if rfc3339Timestamps {
		opts = append(opts, rfc3164.WithRFC3339())
	}
	if lenientDay {
		opts = append(opts, rfc3164.WithLenientDay())
	}
	return opts
}
