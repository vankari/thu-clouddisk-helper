# THU CloudDisk Helper

Seafile Coldstore Toolset — policy-confined streaming backup and restore.

Private Seafile backups with full streaming readback, confined restores, a CLI,
a Codex skill, and an optional **stdio-only MCP server**. Python 3.11+.

The base package uses only the Python standard library. The optional MCP extra
uses the official SDK's maintained v1 compatibility line (`mcp>=1.30,<2`).
No network port is opened. This is an initial, security-reviewed release,
not a certification or a guarantee against a compromised local account/cloud.

**No source-file deletion, arbitrary command, arbitrary URL, or policy-editing
tool is included.** Backup success retains the original. Disk reclamation belongs
to a separately managed administrator workflow, using the verified evidence.

[中文快速开始](docs/QUICKSTART.zh-CN.md) · [Threat model and review](SECURITY.md)

## Install

```sh
python -m venv .venv
# Activate the environment, then:
python -m pip install .
# Optional MCP:
python -m pip install '.[mcp]'
```

Start from `examples/config.local.json`, or `config.windows.json` on Windows.
Replace the example host, library UUID and absolute paths with your own. Create
the input/output directories and the state directory's parent first. Keep the
configuration and state outside the directories you grant to the tool.
POSIX state must be private (0700); on Windows use your private profile and ACLs.

All write permissions are **off** in the examples. Set `read` only on intended
input aliases, `write` only on intended restore aliases, and enable `allow_backup`
or `allow_restore` for the operations you want to grant. Configure
`protected_paths` for active experiments, keys, environments and backups.
State/config paths are automatically protected.

Authentication is local: inject `SEAFILE_API_TOKEN` into the launching process
using your shell or secret manager. For deployments using an existing official
SSO session, the adapter also accepts `SEAFILE_SESSION_ID` and, for directory
creation, `SEAFILE_CSRF_TOKEN`. **Do not put values into JSON examples, Git,
MCP arguments, command arguments or chat messages.** The package does not read
browser cookie databases or store passwords, OTPs, API tokens or short links.
Institution-specific login automation and third-party encryption bundles are
deliberately not included.

## Use the CLI

```sh
seafile-coldstore --config /private/config.json config-check
seafile-coldstore --config /private/config.json inspect input checkpoint.bin
seafile-coldstore --config /private/config.json plan input checkpoint.bin
# Use the archive_id returned above:
seafile-coldstore --config /private/config.json backup ARCHIVE_ID
seafile-coldstore --config /private/config.json archive-status ARCHIVE_ID
seafile-coldstore --config /private/config.json verify ARCHIVE_ID
seafile-coldstore --config /private/config.json restore ARCHIVE_ID restored recovered.bin
```

Each archive gets a random directory below the configured cloud prefix:
`<prefix>/<archive_id>/payload.bin` and `manifest.json`. Its durable identity is
the library UUID, path, committed file ID and size. A `VERIFIED` result requires
full comparison from offset **zero**, stable source identity, and final cloud
ID/size checks. Manifest upload is also read back in full. No checksums or model
loading are performed.

Temporary links are obtained afresh. A refused/expired link or login stops the
operation safely. Reauthenticate through your official provider and restart
with fresh process credentials; the generic package does not bypass MFA or
silently replay an upload with unknown commit status. An explicit retry of the
same backup ID probes the cloud before any new upload, and never overwrites.
Calling `backup` on an already verified ID returns its dated historical receipt;
it is not a fresh availability check. Use `verify` for a new full comparison.
Restore currently requires a registered ID in the private local state. Back up
that state privately; v0.1 does not import an arbitrary cloud manifest as an
authorization record on a new machine.

File data moves in 1 MiB blocks. Restores use unique owned partial files,
fsync and a no-overwrite hardlink commit. Existing destinations are rejected.
If the filesystem cannot support that commit, the partial is retained.
Raw resume offsets/receipts are not accepted by public tools in v0.1; failed
restores require operator inspection before a new attempt. Do not blindly delete
unfamiliar partials. A complete relay stream needs a final commit marker emitted
only after the HTTP EOF has been validated.

## Remote direct transfer and streaming relay

Install the same package on the SSH host in a dedicated Python environment.
Create a **separate policy on the remote host**, with local root aliases,
the same Seafile origin/library/prefix, and its own private bounded state.
Use `examples/config.ssh.json` locally. It references an administrator-owned
SSH config alias, fixed remote Python, remote config and remote root alias.
SSH uses strict known-host checks, batch public-key authentication, no agent/X11
forwarding, no local commands, and no arbitrary worker source code.

On shared HPC filesystems, `st_dev` identifies a device on one host; it is not
a portable filesystem identifier. Create the plan on the same worker host that
will upload and verify the file, and pin the SSH alias to that host. Do not reuse
a producer-node fingerprint or disable device checks to resolve a mismatch.
Have the operator review the mismatch and, when authorized, create a fresh plan
on the selected transfer host. Same-host fingerprint checks remain strict.

The local controller retains account credentials; the remote installed worker
receives only a short-lived same-origin file capability over SSH stdin.
Remote-to-cloud upload and cloud-to-remote restore are outbound HTTPS requests.
For hosts that cannot GET from the cloud directly:

```sh
seafile-coldstore --config /private/config.json restore ARCHIVE_ID remote_output recovered.bin --mode relay
```

The local machine GETs into a bounded pipe to SSH stdin, without staging a whole
file. Sender/receiver processes have a total deadline and bounded receipts.

## Skill and MCP

Copy `skills/seafile-cold-storage` into your agent's skills directory. The Python
wheel also installs a copy under `share/seafile-coldstore/skills`. Use
`$seafile-cold-storage`; configure the trusted policy location separately.

For MCP, install the extra, then configure the host using
`examples/mcp.json`, replacing its Python and private config paths. Secrets must
be injected into the MCP process environment out of band, **not committed** in
the example. The server exposes only:

- `storage_status`, `inspect_file`, `plan_backup`, `archive_status`;
- `backup`, `verify_archive`, `restore_archive`.

Tool parameters cannot provide a URL, account credential, filesystem root,
SSH target, shell command, worker code, configuration replacement or deletion.
An installed MCP is still a capability grant: only expose intended aliases to
an agent you trust to operate within the human's task. Prompt injection cannot
expand the enforced policy, but may misuse permissions you already grant.

## Limits and validation

Defaults: 1 GiB/file, 10 GiB cumulative backup/verification reservations, 10 GiB
cumulative restore reservations, 256 records, 16 MiB aggregate state, 900 seconds
per transfer workflow and 64 MiB filesystem free-space headroom. Failed attempts
retain their budget reservation; tools cannot reset it. Operators may explicitly
raise policy limits. Filesystem free space is **not** an account quota guarantee.

All DNS answers must be public by default; numeric resolved addresses are pinned
for the connection with original TLS hostname validation. Private services need
an explicit `allow_private_network` policy decision for the single configured
origin. No redirects, proxies or TLS-verification bypass are used. Different
fileserver origins and encrypted Seafile libraries are not supported in v0.1.

```sh
python -m unittest discover -s tests -v
python -m build
```

Tests use generated files and mocked/loopback services, not a real account,
research data or GPU. See `docs/SECURITY_REVIEW.md` for findings and boundaries.
Do not publish private policies, state, environment files, receipts or datasets.

## Publish your own repository

Repository: [vankari/thu-clouddisk-helper](https://github.com/vankari/thu-clouddisk-helper).

Use the sanitized source ZIP in a new, separate folder as the Git repository.
It contains only this project. Do not initialize publication from a maintenance
workspace that also contains private configurations or research evidence.
Review `docs/RELEASE_CONTENTS.json`, keep the MIT notice, set your repository's
private vulnerability-reporting channel, and add your own repository URL after
creating it. The supplied workflow performs tests/builds; it does not publish
packages or upload credentials.
