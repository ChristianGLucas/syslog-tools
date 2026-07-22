package nodes

import (
	"context"
	"strings"

	"github.com/leodido/go-syslog/v4/auto"
	"github.com/leodido/go-syslog/v4/rfc3164"
	"github.com/leodido/go-syslog/v4/rfc5424"

	"christiangeorgelucas/syslog-tools/axiom"
	gen "christiangeorgelucas/syslog-tools/gen"
)

// ParseSyslogBatch parses a newline-delimited batch of syslog lines into a
// normalized list of records, auto-detecting RFC 5424 vs RFC 3164 per line
// independently. A line that fails to parse becomes its own failed entry
// rather than aborting the whole batch.
func ParseSyslogBatch(ctx context.Context, ax axiom.Context, input *gen.ParseSyslogBatchInput) (*gen.ParseSyslogBatchOutput, error) {
	text := input.GetText()
	if len(text) > maxBatchBytes {
		return &gen.ParseSyslogBatchOutput{Ok: false, Error: tooLarge("batch text exceeds %d bytes", maxBatchBytes)}, nil
	}
	if text == "" {
		return &gen.ParseSyslogBatchOutput{Ok: true, Entries: nil}, nil
	}

	lines := strings.Split(text, "\n")
	if len(lines) > maxBatchLines {
		return &gen.ParseSyslogBatchOutput{Ok: false, Error: tooLarge("batch has %d lines, exceeds the %d line limit", len(lines), maxBatchLines)}, nil
	}

	out := &gen.ParseSyslogBatchOutput{Ok: true}
	m := auto.NewMachine()
	for i, line := range lines {
		raw := strings.TrimRight(line, "\r")
		lineNo := int32(i + 1)
		if raw == "" {
			// A blank line (common at EOF, or between records in some
			// dumps) is not itself a syslog message — skip it rather than
			// reporting a spurious parse failure.
			continue
		}

		var entryMsg *gen.SyslogMessage
		callErr := safeCall(func() *gen.Error {
			parsed, err := m.Parse([]byte(raw))
			if err != nil {
				entryMsg = failMessage(raw, invalidInput("%v", err))
				return nil
			}
			switch v := parsed.(type) {
			case *rfc5424.SyslogMessage:
				entryMsg = fromRFC5424(v, raw)
			case *rfc3164.SyslogMessage:
				entryMsg = fromRFC3164(v, raw)
			default:
				entryMsg = failMessage(raw, internalErr("unrecognized parsed message type"))
			}
			return nil
		})
		if callErr != nil {
			entryMsg = failMessage(raw, callErr)
		}

		out.Entries = append(out.Entries, &gen.SyslogBatchEntry{LineNumber: lineNo, Message: entryMsg})
		out.TotalLines++
		if entryMsg.GetOk() {
			out.ParsedOk++
		} else {
			out.ParseErrors++
		}
	}
	return out, nil
}
