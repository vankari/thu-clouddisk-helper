# Security policy and threat model

## Trust boundary

This is a local tool, not a multi-tenant storage service. The operator owns the
code, configuration, state directory, SSH configuration, credentials and allowed
directories. MCP tool arguments and cloud metadata are untrusted. A tool caller
must not be able to change those trusted policy inputs.

The implementation addresses path traversal, symlink/reparse aliases, hardlink
source escape, secret-like tool parameters, SSRF/DNS rebinding, redirect and
proxy credential forwarding, partial verification claims, clobbering, unbounded
state, uncontrolled transfer budgets, output flooding and unknown upload commits.

It does not protect against a malicious process with the same OS account that
can replace the program/configuration/private state, an administrator, a hostile
MCP host, a compromised SSH/cloud server, or future cloud data loss/bit rot.
Byte comparison proves equality at verification time, not perpetual retention.
Windows lacks the POSIX directory-handle and mode guarantees in this stdlib
implementation: use private ACLs and trusted local directories. Do not run as
administrator/root or with broad filesystem/SSH permissions.

## Enforced controls

- Policy is loaded once from an operator-owned file, rejects duplicate/unknown
  fields and credentials, and has explicit fixed origin/library/root aliases.
- No source deletion or arbitrary command/API/URL interfaces; workers are fixed
  installed modules, never uploaded executable source.
- Public verification always begins at zero; arbitrary resume input is rejected.
- Source reads stay inside granted roots; configuration/state and protected paths
  are denied. POSIX opens components using `dir_fd` and `O_NOFOLLOW`.
- Restore paths must be new and have existing parents. Hardlink-based commit
  does not replace a destination; only owned partial housekeeping is unlinked.
- Private state uses bounded records/aggregate storage and OS advisory locks.
  Failed transfers retain persistent cumulative budget reservations.
- HTTPS is exact-origin, public-address by default, DNS-pinned, certificate/host
  verified, without redirects or environment proxy handling. A private-address
  exception must be set by the operator, never a tool argument.
- No credential or capability values are logged, returned as tool data, stored
  in receipts, or forwarded into worker environments. Short file capabilities
  alone reach remote workers. This is still sensitive access, so keep SSH peers
  trusted.
- Workflows have absolute deadlines. Metadata, stdin, worker output and state
  have size limits; transfers are serial per state policy. MCP is stdio only.

## Deployment

Use a dedicated private Seafile library and a credential with the least service
permissions available. Application path restrictions are defense in depth, not
a replacement for service-side ACLs. Keep dependencies and the OS patched.
Explicit permissions to back up/restore do not authorize unrelated user tasks.
Grant small dedicated input/restore directories, not a home directory, an
application startup directory or an entire production research tree. A skill is
guidance, not a sandbox: an agent given an unrestricted shell or permission to
rewrite the policy already has authority outside this MCP's boundary. Use a
dedicated OS account/service credential if you need separation from that agent.

Keep the state directory outside tool-readable roots, owned by your service
account (POSIX 0700; files 0600). Keep the config unwritable by untrusted users.
Windows users must enforce the equivalent private ACL. Do not publish state or
production logs. Revoke accidentally disclosed credentials through the provider.

## Reporting

For a vulnerability, contact the repository maintainer using GitHub's private
vulnerability reporting feature when enabled. Do not place real credentials,
private URLs, research artifacts or exploit output from production in public
issues. Until the repository has a private reporting channel, share a minimal
synthetic reproduction privately with its owner. The project does not provide
an HTTP endpoint or offer a hosted service.
