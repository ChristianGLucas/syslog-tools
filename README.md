# syslog-tools

Composable Axiom nodes for deterministic syslog **wire-message** parsing and
construction, published as `christiangeorgelucas/syslog-tools`. Covers both
RFC 5424 (the modern IETF format, with STRUCTURED-DATA) and RFC 3164 (legacy
BSD syslog) — the two formats real-world syslog senders (syslogd, rsyslog,
journald forwarders, network appliances, Cisco IOS devices, etc.) actually
emit.

Built for the Axiom marketplace.

## Use it from your agent or app

Every node in this package is a **live, auto-scaling API endpoint** on the
[Axiom](https://axiomide.com) marketplace — call it from an AI agent or your own
code, with nothing to self-host.

**📦 See it on the marketplace:**
https://dev.axiomide.com/marketplace/christiangeorgelucas/syslog-tools@0.1.0

**Hook it up to an AI agent (MCP).** Add Axiom's hosted MCP server to any MCP
client and every node becomes a typed tool your agent can call — search the
catalog, inspect a schema, and invoke it directly.

```bash
# Claude Code
claude mcp add --transport http axiom https://api.axiomide.com/mcp \
  --header "Authorization: Bearer $AXIOM_API_KEY"
```

Claude Desktop, Cursor, or any config-based client:

```json
{
  "mcpServers": {
    "axiom": {
      "type": "http",
      "url": "https://api.axiomide.com/mcp",
      "headers": { "Authorization": "Bearer YOUR_AXIOM_API_KEY" }
    }
  }
}
```

**Call it from the CLI.**

```bash
axiom invoke christiangeorgelucas/syslog-tools/DecodePriority --input '{ ... }'
```

**Call it over HTTP.**

```bash
curl -X POST https://api.axiomide.com/invocations/v1/nodes/christiangeorgelucas/syslog-tools/0.1.0/DecodePriority \
  -H "Authorization: Bearer $AXIOM_API_KEY" \
  -H 'Content-Type: application/json' \
  -d '{ ... }'
```

> Input/output schema for each node is on the marketplace page above, or via
> `axiom inspect node christiangeorgelucas/syslog-tools/DecodePriority`.

### Get started free

Install the CLI:

```bash
# macOS / Linux — Homebrew
brew install axiomide/tap/axiom

# macOS / Linux — install script
curl -fsSL https://raw.githubusercontent.com/AxiomIDE/axiom-releases/main/install.sh | sh
```

**Windows:** download the `windows/amd64` `.zip` from the
[releases page](https://github.com/AxiomIDE/axiom-releases/releases), unzip it,
and put `axiom.exe` on your `PATH`.

Then `axiom version` to verify, `axiom login` (GitHub or Google) to authenticate,
and create an API key under **Console → API Keys**. Docs and sign-up at
**[axiomide.com](https://axiomide.com)**.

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
