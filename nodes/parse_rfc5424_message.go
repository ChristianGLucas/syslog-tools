package nodes

import (
	"context"
	"strings"

	"github.com/leodido/go-syslog/v4/rfc5424"

	"christiangeorgelucas/syslog-tools/axiom"
	gen "christiangeorgelucas/syslog-tools/gen"
)

// ParseRFC5424Message parses one RFC 5424 syslog line strictly as RFC 5424,
// extracting VERSION, timestamp, hostname, app-name, procid, msgid, every
// STRUCTURED-DATA element, and the free-form message.
func ParseRFC5424Message(ctx context.Context, ax axiom.Context, input *gen.ParseRFC5424MessageInput) (*gen.SyslogMessage, error) {
	raw := strings.TrimRight(input.GetLine(), "\r\n")
	if raw == "" {
		return failMessage(raw, invalidInput("line is empty")), nil
	}
	if len(raw) > maxLineBytes {
		return failMessage(raw, tooLarge("line exceeds %d bytes", maxLineBytes)), nil
	}

	opts := rfc5424Options(input.GetOptionalPriority(), input.GetBestEffort(), input.GetCompliantMsg())

	var result *gen.SyslogMessage
	callErr := safeCall(func() *gen.Error {
		p := rfc5424.NewParser(opts...)
		parsed, err := p.Parse([]byte(raw))
		if err != nil {
			// Best-effort mode: the machine returns a partial message
			// alongside the error. Surface the recovered fields but keep
			// ok=false — the caller asked for recovery, not silent success.
			if v, ok := parsed.(*rfc5424.SyslogMessage); ok && v != nil {
				m := fromRFC5424(v, raw)
				m.Ok = false
				m.Error = invalidInput("%v", err)
				result = m
				return nil
			}
			result = failMessage(raw, invalidInput("%v", err))
			return nil
		}
		v, ok := parsed.(*rfc5424.SyslogMessage)
		if !ok || v == nil {
			result = failMessage(raw, internalErr("unrecognized parsed message type"))
			return nil
		}
		result = fromRFC5424(v, raw)
		return nil
	})
	if callErr != nil {
		return failMessage(raw, callErr), nil
	}
	return result, nil
}
