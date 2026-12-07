# AgentSeal lockfile v1

`agent-lock.json` is the baseline of agent configuration surfaces for a repository.
It is generated locally and validated before it is consumed by `verify` or `diff`.

## Generate and refresh

```bash
agentseal lock [root]
agentseal verify [root]
agentseal diff <before-lockfile> <after-lockfile>
agentseal trust <path>
agentseal trust --all --yes
```

With no root, both `lock` and `verify` use the current directory. `lock` writes
or atomically refreshes `<root>/agent-lock.json`. The lockfile is excluded from
its own inventory.

## Format

```json
{
  "lockfileVersion": 1,
  "tool": "agentseal/0.1.0-alpha.0",
  "generatedAt": "2026-12-07T16:30:53.206Z",
  "entries": [
    {
      "path": ".claude/settings.json",
      "kind": "hook-config",
      "provider": "claude-code",
      "sha256": "0000000000000000000000000000000000000000000000000000000000000000",
      "sha256Normalized": "0000000000000000000000000000000000000000000000000000000000000000",
      "size": 812,
      "mode": "100755",
      "trust": "unsigned",
      "signature": null
    }
  ],
  "packs": []
}
```

Unknown keys are rejected. Every entry path is normalized and relative to the
repository root; absolute paths, backslashes, `.`/`..` segments, NUL bytes,
duplicate paths and Unicode paths outside NFC are rejected.

### Top-level fields

| Field | Meaning |
|---|---|
| `lockfileVersion` | Public format version. Only `1` is accepted. |
| `tool` | AgentSeal implementation identifier that generated the file. |
| `generatedAt` | ISO 8601 UTC timestamp. It is metadata, not part of semantic verification. |
| `entries` | Agent configuration surfaces found in the repository inventory. |
| `packs` | External rule or skill packs whose exact blobs are tracked by digest. |

### Entry fields

| Field | Meaning |
|---|---|
| `path` | Normalized repository-relative path using `/` separators. |
| `kind` | Surface category, such as `context`, `hook-config`, `mcp` or `skill`. |
| `provider` | Agent provider that owns or recognizes the surface. |
| `sha256` | SHA-256 of the exact raw bytes; this is the verification digest. |
| `sha256Normalized` | Diagnostic digest after NFC and line-ending normalization. |
| `size` | Exact decoded or raw byte size recorded from inventory. |
| `mode` | POSIX-style mode: `100644` or `100755`. |
| `trust` | Local review state: `unsigned`, `reviewed` or `pinned-upstream`. |
| `reviewedBy` / `reviewedAt` | Optional attribution and timestamp for a local review. |
| `signature` | Optional metadata field; it is not a lock entry signature itself. |

## Hash semantics

`sha256` is always the primary integrity value. It is calculated over the exact
bytes read from the file. `sha256Normalized` is diagnostic only; it is never
used to decide that a file is unchanged.

This distinction matters for Unicode and line-ending attacks: normalization
does not hide added control characters or changed bytes from verification.

Mode changes and size or provider metadata changes are also drift. Additions
and removals are reported separately.

## Trust annotations

`trust` is a local review annotation, not cryptographic proof:

- `unsigned` is the state of a newly generated entry.
- `reviewed` means a local reviewer accepted the current entry.
- `pinned-upstream` is a non-cryptographic upstream-pinned annotation.

`agentseal trust <path>` changes one unsigned entry. `trust --all --yes` changes
every unsigned entry and requires explicit confirmation. The reviewer identity
comes from `git config user.name` and the result has a UTC timestamp.

Pack signatures use a separate sidecar and explicit trust policy. See
[`contracts-v1.md`](contracts-v1.md#71-verificacion-de-firmas-de-packs-t25).

## Verify

```bash
agentseal verify [root]
agentseal verify [root] --ci
agentseal verify [root] --trust-policy policy.json
```

`verify` reloads and strictly validates `agent-lock.json`, inventories the
current repository, and compares the lock entry and pack baselines.

Exit codes:

| Code | Meaning |
|---|---|
| `0` | The inventory and all required pack checks are clean. |
| `1` | Drift or a pack is not trusted; changes are reported as findings. |
| `2` | Usage, malformed JSON, invalid schema or invalid trust input. |
| `3` | Environment or engine failure, including incomplete inventory or unavailable verification dependencies. |

For modified files, AgentSeal reports before/after SHA-256 values and a bounded
preview of the current text with invisible characters escaped. Previous file
contents are not stored in the lockfile.

Use `--ci` for a machine-readable JSON result. It preserves these exit codes;
normal mode retains the human-readable report.

## Diff

```bash
agentseal diff before/agent-lock.json after/agent-lock.json
```

`diff` validates both lockfiles and compares:

- tool metadata;
- entry fields and trust annotations;
- pack digests and attestations;
- entry and pack order.

Only `generatedAt` is ignored for semantic comparison. Added and removed entries
include their zero-based source position. Reordering of otherwise common entries
is reported independently.

## Limits and guarantees

AgentSeal guarantees only the conditions described in this file and in
[`contracts-v1.md`](contracts-v1.md). It does not prevent a malicious process
from modifying files after verification, and it does not provide an authenticated
chain of custody.

The current guarantees are:

- strict v1 schema validation;
- normalized, repository-relative paths;
- rejection of symlinked lockfiles;
- exact raw-byte hashing of supported inventory files;
- deterministic entry and change ordering;
- exclusion of `agent-lock.json` from its own inventory;
- refusal to report a clean result when inventory limits or read failures make
  verification incomplete.

The lockfile does **not** prove:

- that agent instructions are safe or comply with a policy;
- that generated configuration came from a trusted human or publisher;
- that a file cannot change immediately after `verify`;
- that reviewed/unsigned/pinned state is a cryptographic signature;
- that all repository files were inspected if configured limits were reached;
- that a behavioral sandbox ran or that a hook/MCP server did not perform
  hidden actions.

Inspect and review configuration changes before updating the baseline.
