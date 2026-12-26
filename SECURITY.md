# Security Policy

## Scope

t-ron is a security middleware library for MCP tool call dispatch. It enforces
per-agent permissions, rate limiting, payload scanning, pattern analysis, and
tamper-proof audit logging via libro hash chains.

The primary security-relevant surface areas are:

- **Injection detection** — scanning for SQL, shell and template injection and
  path traversal in tool parameters.
- **Policy enforcement** — per-agent ACLs with glob matching; deny-wins
  semantics.
- **Audit integrity** — libro cryptographic hash chain for tamper detection.
- **Memory** — Cyrius has no `unsafe` boundary, so every module handles raw
  pointers.
- **Serialisation boundaries** — TOML policy parsing, JSON parameter scanning.

What t-ron trusts, what it does not, and where it stops is in the
[threat model](docs/development/threat-model.md).

## Supported Versions

| Version | Supported |
| ------- | --------- |
| 2.2.x   | Yes       |
| < 2.2   | No        |

## Reporting a Vulnerability

If you discover a security vulnerability in t-ron, please report it
responsibly:

1. **Email** [security@agnos.dev](mailto:security@agnos.dev) with a description
   of the issue, steps to reproduce, and any relevant context.
2. **Do not** open a public issue for security vulnerabilities.
3. You will receive an acknowledgment within **48 hours**.
4. We follow a **90-day disclosure timeline**. We will work with you to
   coordinate public disclosure after a fix is available.

## Security Design

- Default deny posture — unknown agents and tools are blocked unless explicitly
  allowed.
- Deny-wins semantics — a deny pattern always overrides a matching allow.
- Fail closed — a check that cannot read its input, or is refused memory for it,
  denies. Pattern analysis and cross-agent correlation, which never deny, flag. A
  process whose heap is exhausted may stop instead.
- The scanner is written by hand and has no regular expressions, so no pattern
  can backtrack.
- Audit chain uses libro's SHA-256 hash linking with length-prefixed fields
  and canonical JSON for deterministic, tamper-evident logging.
- t-ron is single-threaded: drive it from one thread
  ([overview](docs/architecture/overview.md#concurrency)).
- Every dependency is pinned by tag, commit and file hash in `cyrius.lock`, and
  CI refuses any difference.
