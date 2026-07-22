package nodes

import (
	"bytes"
	"context"

	syslog "github.com/leodido/go-syslog/v4"
	"github.com/leodido/go-syslog/v4/nontransparent"
	"github.com/leodido/go-syslog/v4/octetcounting"
	"github.com/leodido/go-syslog/v4/rfc3164"
	"github.com/leodido/go-syslog/v4/rfc5424"

	"christiangeorgelucas/syslog-tools/axiom"
	gen "christiangeorgelucas/syslog-tools/gen"
)

// ParseFramedSyslogStream decodes an RFC 6587-framed syslog byte stream
// (octet-counting or non-transparent trailer-delimited) into a list of
// parsed SyslogMessage records.
func ParseFramedSyslogStream(ctx context.Context, ax axiom.Context, input *gen.ParseFramedSyslogStreamInput) (*gen.ParseFramedSyslogStreamOutput, error) {
	data := input.GetData()
	if len(data) == 0 {
		return &gen.ParseFramedSyslogStreamOutput{Ok: false, Error: invalidInput("data is empty")}, nil
	}
	if len(data) > maxStreamBytes {
		return &gen.ParseFramedSyslogStreamOutput{Ok: false, Error: tooLarge("data exceeds %d bytes", maxStreamBytes)}, nil
	}
	// framing has no default: octet-counting and non-transparent framing
	// parse the SAME bytes completely differently, so silently guessing one
	// on an empty/unrecognized value would misparse every message rather
	// than fail cleanly. message_format below is different — "auto" is a
	// safe, documented default because it only affects per-message grammar
	// detection, not how the stream is chunked into messages at all.
	framing := input.GetFraming()
	if framing != "octet_counting" && framing != "non_transparent" {
		return &gen.ParseFramedSyslogStreamOutput{Ok: false, Error: invalidInput("framing must be \"octet_counting\" or \"non_transparent\", got %q", framing)}, nil
	}
	messageFormat := input.GetMessageFormat()
	if messageFormat == "" {
		messageFormat = "auto"
	}
	if messageFormat != "auto" && messageFormat != "rfc5424" && messageFormat != "rfc3164" {
		return &gen.ParseFramedSyslogStreamOutput{Ok: false, Error: invalidInput("message_format must be \"auto\", \"rfc5424\", or \"rfc3164\", got %q", messageFormat)}, nil
	}

	var results []*gen.SyslogMessage
	listener := func(res *syslog.Result) {
		if res == nil {
			return
		}
		if res.Error != nil {
			results = append(results, failMessage("", invalidInput("%v", res.Error)))
			return
		}
		switch v := res.Message.(type) {
		case *rfc5424.SyslogMessage:
			results = append(results, fromRFC5424(v, ""))
		case *rfc3164.SyslogMessage:
			results = append(results, fromRFC3164(v, ""))
		default:
			results = append(results, failMessage("", internalErr("unrecognized parsed message type")))
		}
	}

	callErr := safeCall(func() *gen.Error {
		var p syslog.Parser
		switch framing {
		case "octet_counting":
			opts := []syslog.ParserOption{syslog.WithListener(listener), syslog.WithMaxMessageLength(maxLineBytes)}
			switch messageFormat {
			case "rfc5424":
				p = octetcounting.NewParser(opts...)
			case "rfc3164":
				p = octetcounting.NewParserRFC3164(opts...)
			default:
				p = octetcounting.NewParserAuto(opts...)
			}
		default: // "non_transparent"
			trailer := nontransparent.LF
			if input.GetNulTrailer() {
				trailer = nontransparent.NUL
			}
			opts := []syslog.ParserOption{syslog.WithListener(listener), nontransparent.WithTrailer(trailer)}
			switch messageFormat {
			case "rfc5424":
				p = nontransparent.NewParser(opts...)
			case "rfc3164":
				p = nontransparent.NewParserRFC3164(opts...)
			default:
				p = nontransparent.NewParserAuto(opts...)
			}
		}
		p.Parse(bytes.NewReader(data))
		return nil
	})
	if callErr != nil {
		return &gen.ParseFramedSyslogStreamOutput{Ok: false, Error: callErr}, nil
	}
	if len(results) > maxBatchLines {
		return &gen.ParseFramedSyslogStreamOutput{Ok: false, Error: tooLarge("stream contains %d framed messages, exceeds the %d message limit", len(results), maxBatchLines)}, nil
	}
	return &gen.ParseFramedSyslogStreamOutput{Ok: true, Messages: results}, nil
}
