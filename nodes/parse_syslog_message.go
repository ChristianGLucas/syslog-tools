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

// ParseSyslogMessage parses one syslog line, auto-detecting whether it is
// RFC 5424 or RFC 3164 (BSD) format, into the canonical SyslogMessage
// record. Use ParseRFC5424Message or ParseRFC3164Message directly for
// format-specific options.
func ParseSyslogMessage(ctx context.Context, ax axiom.Context, input *gen.ParseSyslogMessageInput) (*gen.SyslogMessage, error) {
	raw := strings.TrimRight(input.GetLine(), "\r\n")
	if raw == "" {
		return failMessage(raw, invalidInput("line is empty")), nil
	}
	if len(raw) > maxLineBytes {
		return failMessage(raw, tooLarge("line exceeds %d bytes", maxLineBytes)), nil
	}

	var result *gen.SyslogMessage
	callErr := safeCall(func() *gen.Error {
		m := auto.NewMachine()
		parsed, err := m.Parse([]byte(raw))
		if err != nil {
			result = failMessage(raw, invalidInput("%v", err))
			return nil
		}
		switch v := parsed.(type) {
		case *rfc5424.SyslogMessage:
			result = fromRFC5424(v, raw)
		case *rfc3164.SyslogMessage:
			result = fromRFC3164(v, raw)
		default:
			result = failMessage(raw, internalErr("unrecognized parsed message type"))
		}
		return nil
	})
	if callErr != nil {
		return failMessage(raw, callErr), nil
	}
	return result, nil
}
