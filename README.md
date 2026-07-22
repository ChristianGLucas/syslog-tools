# syslog-tools

Composable Axiom nodes for deterministic syslog **wire-message** parsing and
construction, published as `christiangeorgelucas/syslog-tools`. Covers both
RFC 5424 (the modern IETF format, with STRUCTURED-DATA) and RFC 3164 (legacy
BSD syslog) — the two formats real-world syslog senders (syslogd, rsyslog,
journald forwarders, network appliances, Cisco IOS devices, etc.) actually
emit.

Built for the Axiom marketplace.

## Why this is distinct from our other log/config packages

This package is the syslog(3) **wire message format** specifically: the
`<PRI>...` line grammar defined by RFC 5424 and RFC 3164, and its RFC 6587
TCP framings. It is deliberately **not**:

- `weblog-tools` — HTTP access-log lines (Apache/nginx Combined/Common Log
  Format), a completely different grammar with no syslog envelope at all.
- `nginx-config-tools` — nginx's own configuration-file syntax.
- `systemd-unit-tools` — systemd unit-file syntax.

## What's here

Eight stateless nodes, wrapping [leodido/go-syslog v4](https://github.com/leodido/go-syslog)
(MIT — the maintained continuation of `influxdata/go-syslog`):

- **DecodePriority** — decode a PRI value into facility + severity.
- **ParseSyslogMessage** — auto-detect RFC 5424 vs RFC 3164 and parse one line.
- **ParseRFC5424Message** — strict RFC 5424 parse, with STRUCTURED-DATA.
- **ParseRFC3164Message** — strict RFC 3164 (BSD) parse, with a year hint for
  the year-less Stamp timestamp.
- **BuildRFC5424Line** — encode structured fields back into an RFC 5424 line.
- **ParseSyslogBatch** — decode a newline-delimited log dump into records.
- **ParseFramedSyslogStream** — decode an RFC 6587-framed TCP/TLS byte
  stream (octet-counting or non-transparent trailer framing).
- **ListFacilitiesAndSeverities** — the RFC 5427/5424 facility and severity
  reference tables.

All eight nodes share one canonical `SyslogMessage` envelope, so a parsed
record round-trips straight into `BuildRFC5424Line` unchanged.

## License

MIT. See `LICENSE`.
