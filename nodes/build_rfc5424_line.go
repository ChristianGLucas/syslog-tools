package nodes

import (
	"context"
	"strings"
	"time"

	"github.com/leodido/go-syslog/v4/common"
	"github.com/leodido/go-syslog/v4/rfc5424"

	"christiangeorgelucas/syslog-tools/axiom"
	gen "christiangeorgelucas/syslog-tools/gen"
)

// isRFC5424PrintUSASCII reports whether s is entirely RFC 5424 PRINTUSASCII
// (visible US-ASCII, %d33-126 — excludes space and DEL) or empty.
func isRFC5424PrintUSASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c < 0x21 || c > 0x7E {
			return false
		}
	}
	return true
}

// isRFC5424SDName reports whether s is a valid RFC 5424 SD-ID / PARAM-NAME:
// PRINTUSASCII excluding '=', ']', and '"'.
func isRFC5424SDName(s string) bool {
	if !isRFC5424PrintUSASCII(s) {
		return false
	}
	return !strings.ContainsAny(s, `=]"`)
}

// hasLineBreak reports whether s contains a bare CR or LF. The wrapped
// builder's structured-data escaping (common.EscapeBytes) only escapes
// backslash, ']', and '"' — it does NOT escape newlines — so a caller
// value containing one would silently break the single-line framing of the
// built syslog line (and could be used to smuggle a fake trailing "line"
// into a downstream consumer that reads by newline). Reject rather than
// let the library emit it.
func hasLineBreak(s string) bool {
	return strings.ContainsAny(s, "\r\n")
}

// BuildRFC5424Line encodes facility, severity, timestamp, hostname,
// app-name, procid, msgid, structured-data elements, and a message into a
// well-formed RFC 5424 syslog line.
func BuildRFC5424Line(ctx context.Context, ax axiom.Context, input *gen.BuildRFC5424LineInput) (*gen.BuildRFC5424LineOutput, error) {
	if input.GetFacility() < 0 || input.GetFacility() > 23 {
		return &gen.BuildRFC5424LineOutput{Ok: false, Error: invalidInput("facility %d is out of range [0, 23]", input.GetFacility())}, nil
	}
	if input.GetSeverity() < 0 || input.GetSeverity() > 7 {
		return &gen.BuildRFC5424LineOutput{Ok: false, Error: invalidInput("severity %d is out of range [0, 7]", input.GetSeverity())}, nil
	}
	if len(input.GetHostname()) > maxHostnameBytes || (input.GetHostname() != "" && !isRFC5424PrintUSASCII(input.GetHostname())) {
		return &gen.BuildRFC5424LineOutput{Ok: false, Error: invalidInput("hostname must be <= %d bytes of printable US-ASCII", maxHostnameBytes)}, nil
	}
	if len(input.GetAppName()) > maxAppNameBytes || (input.GetAppName() != "" && !isRFC5424PrintUSASCII(input.GetAppName())) {
		return &gen.BuildRFC5424LineOutput{Ok: false, Error: invalidInput("app_name must be <= %d bytes of printable US-ASCII", maxAppNameBytes)}, nil
	}
	if len(input.GetProcId()) > maxProcIDBytes || (input.GetProcId() != "" && !isRFC5424PrintUSASCII(input.GetProcId())) {
		return &gen.BuildRFC5424LineOutput{Ok: false, Error: invalidInput("proc_id must be <= %d bytes of printable US-ASCII", maxProcIDBytes)}, nil
	}
	if len(input.GetMsgId()) > maxMsgIDBytes || (input.GetMsgId() != "" && !isRFC5424PrintUSASCII(input.GetMsgId())) {
		return &gen.BuildRFC5424LineOutput{Ok: false, Error: invalidInput("msg_id must be <= %d bytes of printable US-ASCII", maxMsgIDBytes)}, nil
	}
	if len(input.GetMessage()) > maxBuiltMsgBytes {
		return &gen.BuildRFC5424LineOutput{Ok: false, Error: tooLarge("message exceeds %d bytes", maxBuiltMsgBytes)}, nil
	}
	if hasLineBreak(input.GetMessage()) {
		return &gen.BuildRFC5424LineOutput{Ok: false, Error: invalidInput("message must not contain a CR or LF")}, nil
	}
	// The builder's SetTimestamp silently no-ops (leaving NILVALUE "-" in
	// the output) on a value that doesn't match RFC 5424's TIMESTAMP
	// grammar — validate explicitly so a malformed timestamp is a reported
	// error, not a silently-dropped field.
	if input.GetTimestamp() != "" {
		if _, err := time.Parse(time.RFC3339Nano, input.GetTimestamp()); err != nil {
			return &gen.BuildRFC5424LineOutput{Ok: false, Error: invalidInput("timestamp %q is not a valid RFC 3339 instant: %v", input.GetTimestamp(), err)}, nil
		}
	}
	seenIDs := make(map[string]bool, len(input.GetStructuredData()))
	for _, elem := range input.GetStructuredData() {
		if !isRFC5424SDName(elem.GetId()) || len(elem.GetId()) > maxSDIDBytes {
			return &gen.BuildRFC5424LineOutput{Ok: false, Error: invalidInput("structured_data id %q must be <= %d bytes, printable US-ASCII, excluding '=', ']', '\"'", elem.GetId(), maxSDIDBytes)}, nil
		}
		if seenIDs[elem.GetId()] {
			return &gen.BuildRFC5424LineOutput{Ok: false, Error: invalidInput("duplicate structured_data id %q", elem.GetId())}, nil
		}
		seenIDs[elem.GetId()] = true
		for name, value := range elem.GetParams() {
			if !isRFC5424SDName(name) || len(name) > maxSDIDBytes {
				return &gen.BuildRFC5424LineOutput{Ok: false, Error: invalidInput("structured_data %q param name %q must be <= %d bytes, printable US-ASCII, excluding '=', ']', '\"'", elem.GetId(), name, maxSDIDBytes)}, nil
			}
			if hasLineBreak(value) {
				return &gen.BuildRFC5424LineOutput{Ok: false, Error: invalidInput("structured_data %q param %q value must not contain a CR or LF", elem.GetId(), name)}, nil
			}
		}
	}

	var result *gen.BuildRFC5424LineOutput
	callErr := safeCall(func() *gen.Error {
		msg := &rfc5424.SyslogMessage{}
		msg.SetPriority(uint8(input.GetFacility()*8 + input.GetSeverity()))
		msg.SetVersion(1)
		// Every setter below silently no-ops on a value that doesn't match
		// its RFC 5424 grammar (documented behavior of this builder) rather
		// than erroring — so each call is followed by a check that the
		// field actually landed. This is a defense-in-depth cross-check
		// against the library's own state, independent of (and stricter
		// than) the pre-validation above: it catches any grammar nuance
		// the pre-validation didn't anticipate, instead of silently
		// shipping a line missing a field the caller explicitly set.
		if input.GetTimestamp() != "" {
			msg.SetTimestamp(input.GetTimestamp())
			if msg.Timestamp == nil {
				result = &gen.BuildRFC5424LineOutput{Ok: false, Error: invalidInput("timestamp %q was rejected by the RFC 5424 grammar", input.GetTimestamp())}
				return nil
			}
		}
		if input.GetHostname() != "" {
			msg.SetHostname(input.GetHostname())
			if msg.Hostname == nil {
				result = &gen.BuildRFC5424LineOutput{Ok: false, Error: invalidInput("hostname %q was rejected by the RFC 5424 grammar", input.GetHostname())}
				return nil
			}
		}
		if input.GetAppName() != "" {
			msg.SetAppname(input.GetAppName())
			if msg.Appname == nil {
				result = &gen.BuildRFC5424LineOutput{Ok: false, Error: invalidInput("app_name %q was rejected by the RFC 5424 grammar", input.GetAppName())}
				return nil
			}
		}
		if input.GetProcId() != "" {
			msg.SetProcID(input.GetProcId())
			if msg.ProcID == nil {
				result = &gen.BuildRFC5424LineOutput{Ok: false, Error: invalidInput("proc_id %q was rejected by the RFC 5424 grammar", input.GetProcId())}
				return nil
			}
		}
		if input.GetMsgId() != "" {
			msg.SetMsgID(input.GetMsgId())
			if msg.MsgID == nil {
				result = &gen.BuildRFC5424LineOutput{Ok: false, Error: invalidInput("msg_id %q was rejected by the RFC 5424 grammar", input.GetMsgId())}
				return nil
			}
		}
		for _, elem := range input.GetStructuredData() {
			msg.SetElementID(elem.GetId())
			if msg.StructuredData == nil {
				result = &gen.BuildRFC5424LineOutput{Ok: false, Error: invalidInput("structured_data id %q was rejected by the RFC 5424 grammar", elem.GetId())}
				return nil
			}
			if _, ok := (*msg.StructuredData)[elem.GetId()]; !ok {
				result = &gen.BuildRFC5424LineOutput{Ok: false, Error: invalidInput("structured_data id %q was rejected by the RFC 5424 grammar", elem.GetId())}
				return nil
			}
			for name, value := range elem.GetParams() {
				// SetParameter's grammar operates on the WIRE-escaped form
				// (the same text you'd see in a real SD-PARAM) and decodes
				// it into the internal value — it does not accept a raw
				// value containing an unescaped '"', ']', or '\' (silently
				// storing an empty string instead, per this builder's
				// documented no-op-on-mismatch behavior). Pre-escape with
				// the library's own common.EscapeBytes — the same function
				// String() uses on the way back out — so SetParameter
				// decodes it right back to our original raw value.
				msg.SetParameter(elem.GetId(), name, common.EscapeBytes(value))
				if got, ok := (*msg.StructuredData)[elem.GetId()][name]; !ok || got != value {
					result = &gen.BuildRFC5424LineOutput{Ok: false, Error: invalidInput("structured_data %q param %q value was rejected by the RFC 5424 grammar", elem.GetId(), name)}
					return nil
				}
			}
		}
		if input.GetMessage() != "" {
			msg.SetMessage(input.GetMessage())
			if msg.Message == nil {
				result = &gen.BuildRFC5424LineOutput{Ok: false, Error: invalidInput("message was rejected by the RFC 5424 grammar")}
				return nil
			}
		}

		if !msg.Valid() {
			result = &gen.BuildRFC5424LineOutput{Ok: false, Error: invalidInput("assembled fields do not form a structurally valid RFC 5424 message")}
			return nil
		}
		line, err := msg.String()
		if err != nil {
			result = &gen.BuildRFC5424LineOutput{Ok: false, Error: invalidInput("%v", err)}
			return nil
		}
		result = &gen.BuildRFC5424LineOutput{Ok: true, Line: line}
		return nil
	})
	if callErr != nil {
		return &gen.BuildRFC5424LineOutput{Ok: false, Error: callErr}, nil
	}
	return result, nil
}
