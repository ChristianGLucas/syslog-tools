package nodes

import (
	"context"
	"strings"

	"github.com/leodido/go-syslog/v4/rfc3164"

	"christiangeorgelucas/syslog-tools/axiom"
	gen "christiangeorgelucas/syslog-tools/gen"
)

// ParseRFC3164Message parses one RFC 3164 (legacy BSD syslog) line strictly
// as RFC 3164. Pass `year` to normalize the source's year-less Stamp
// timestamp to a real RFC 3339 instant.
func ParseRFC3164Message(ctx context.Context, ax axiom.Context, input *gen.ParseRFC3164MessageInput) (*gen.SyslogMessage, error) {
	raw := strings.TrimRight(input.GetLine(), "\r\n")
	if raw == "" {
		return failMessage(raw, invalidInput("line is empty")), nil
	}
	if len(raw) > maxLineBytes {
		return failMessage(raw, tooLarge("line exceeds %d bytes", maxLineBytes)), nil
	}
	if input.GetYear() != 0 && (input.GetYear() < 1970 || input.GetYear() > 9999) {
		return failMessage(raw, invalidInput("year %d is out of range [1970, 9999]", input.GetYear())), nil
	}

	opts := rfc3164Options(input.GetYear(), input.GetOptionalPriority(), input.GetBestEffort(), input.GetRfc3339Timestamps(), input.GetLenientDay())

	var result *gen.SyslogMessage
	callErr := safeCall(func() *gen.Error {
		p := rfc3164.NewParser(opts...)
		parsed, err := p.Parse([]byte(raw))
		if err != nil {
			if v, ok := parsed.(*rfc3164.SyslogMessage); ok && v != nil {
				m := fromRFC3164(v, raw)
				m.Ok = false
				m.Error = invalidInput("%v", err)
				result = m
				return nil
			}
			result = failMessage(raw, invalidInput("%v", err))
			return nil
		}
		v, ok := parsed.(*rfc3164.SyslogMessage)
		if !ok || v == nil {
			result = failMessage(raw, internalErr("unrecognized parsed message type"))
			return nil
		}
		result = fromRFC3164(v, raw)
		return nil
	})
	if callErr != nil {
		return failMessage(raw, callErr), nil
	}
	return result, nil
}
