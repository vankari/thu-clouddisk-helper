# Initial security review — 2026-12-02

Scope: source inspection, independent adversarial review, synthetic reproduction,
and local tests of the public v0.1 package. No attack against a live provider,
SSH account, research project or production credentials was performed.

## Findings resolved before packaging

| Finding | Consequence if exposed | Public release treatment |
|---|---|---|
| Caller-declared network/filesystem allowlists in the earlier private scripts | A caller could enlarge its own read/write destination boundary | Fixed operator policy; only aliases/relative paths/registered IDs in tools |
| Dynamic remote Python-source loader | Arbitrary execution if generalized into an endpoint | Fixed installed worker module; no source/command parameter |
| Same-origin checking without address validation | Internal-address requests or DNS rebinding | Check all DNS results, pin numeric address, preserve TLS SNI/host validation |
| Caller-supplied resume could label a suffix as a full comparison | False confidence in a corrupt prefix | Public verification always starts at zero; exact receipt coverage checked |
| Invalid restore links could create new partials first | File-count/disk exhaustion | Pure input/link validation first; persistent byte/record limits |
| Generic source unlink had a pathname race | Wrong file could be removed in hostile shared directories | No original-file deletion code or interface shipped |
| Institution-specific JS executed through Node VM | VM is not a security isolation boundary; provenance/licensing ambiguity | Entire provider SSO/SM2 bundle excluded |
| Raw authentication diagnostics and unbounded responses | Secret-like data leakage or memory exhaustion | Fixed error codes, bounded metadata/state/stdio/worker output |
| Retrying the same failed archive reused a budget key | Repeated payload transfer without further reservation | A fresh charged attempt ID for each external retry |
| Concurrent inspection could spawn excess workers | Process/resource exhaustion | MCP fail-fast gate and cross-process operation lock/deadline |
| A custom credential environment name could survive worker filtering | Account value could reach a data worker | Explicit case-normalized exclusion, including custom names |
| Restore accepted a success word without complete output identity | False RESTORED result after a malformed receipt | Check size, regular-file metadata, link count, local target when applicable |
| Restore network adapter positional-argument incompatibility | A valid restore stopped after making a partial | Fixed signature, covered by production-adapter and workflow tests |

The earlier private source-disposition workflow required full verification from
offset zero separately; its completed disposition was not affected by the
synthetic suffix-only finding. Private project-specific logic and records are
not part of this release.

## Validation and supply chain

See `VALIDATION.json` for the recorded test totals and advisory lookup.
The base runtime has no third-party dependencies. The optional stdio adapter was
tested with official `mcp` 1.30.0; its 27 installed runtime dependencies were
queried with `pip-audit` on the review date, with no known vulnerabilities found.
This is a point-in-time advisory lookup, not proof that dependencies are safe.
The public package does not vendor any third-party authentication JavaScript.

The GitHub workflow grants read-only repository access, disables checkout
credential persistence, and pins the two Actions to verified upstream commits.
It provides Ubuntu/Windows and Python 3.11/3.13 coverage when you run it in
GitHub; the initial local execution was Windows/Python 3.11. No GitHub repository
was created or published during preparation.

The release inventory is restricted to source, tests, public documentation,
sanitized examples and skill metadata. Production configuration, state, logs,
secrets, SSH identities, private library IDs and research artifacts are excluded.

## Remaining boundaries

Publication CI exposed two additional compatibility cases. Ephemeral relay test
certificates now include the standard CA/server extensions and enable strict
X.509 checks on older Python versions too. Windows metadata checks also account
for CPython's distinct path-ctime and handle-ChangeTime views. Cross-view checks
bind file identity and birthtime; each view retains its own full before/after
ctime checks. Persistent source fingerprints keep real handle ChangeTime.
Only closing our own restore write handle may establish a refreshed ChangeTime
baseline after verifying all other identity/content metadata. New regressions
cover same-size rewriting followed by restoration of mtime. This compatibility
change received a separate independent security review. See the
[upstream CPython report](https://github.com/python/cpython/issues/157671).

- The local MCP host, operator policy/state, allowed directories, installed
  workers, SSH configuration and provider are trusted. This is not a public
  HTTP/multi-tenant service, and should not be converted into one without a new
  authentication/authorization and isolation design.
- A same-authority local process or administrator can replace code/state or
  interfere with files. Windows requires private operator-managed ACLs and does
  not provide all POSIX directory-handle guarantees here.
- A compromised cloud/SSH peer, future loss/bit rot or a dishonest metadata
  service is outside the proof. Full comparison proves equality at a particular
  verification time. Historical VERIFIED receipts are dated evidence.
- An unknown upload commit must be reconciled; the protocol does not guarantee
  atomic exactly-once delivery or the absence of provider-side staging objects.
- Budget reservations count logical payloads, not exact wire traffic. Upload,
  readback, framing and metadata consume additional network bytes. Failed
  attempts remain charged. Filesystem free-space checks do not prove account
  quota availability.
- v0.1 restore requires the privately registered local archive state. Arbitrary
  cloud manifests cannot grant themselves restore authority; self-service state
  import and public resume offsets are not implemented.
- Source reclamation is intentionally outside the public toolset. Backup success
  does not authorize deleting unique originals or relaxing dependency protection.

## Primary references

- [Official MCP SDK v1 maintenance documentation](https://py.sdk.modelcontextprotocol.io/v1/)
- [MCP stdio transport specification](https://modelcontextprotocol.io/specification/2025-11-25/basic/transports)
- [MCP tool schemas and interaction guidance](https://modelcontextprotocol.io/specification/2025-11-25/server/tools)
- [Seafile API implementation](https://github.com/haiwen/seahub/blob/master/seahub/api2/views.py)
- [Seafile fileserver upload implementation](https://github.com/haiwen/seafile-server/blob/master/server/upload-file.c)
- [Node VM isolation limitation](https://nodejs.org/api/vm.html#vm-executing-javascript)
