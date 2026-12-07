# AgentSeal

**Status: early alpha (`0.1.0-alpha`).** Today this is a static scanner and
lockfile generator: it discovers agent configuration surfaces, evaluates
bundled YAML rules, reports findings and Unicode facts, and supports strict
configuration, report baselines, and lockfiles with local review annotations.
There is no behavioral sandbox or security guarantee. Do not rely on it to
protect anything.

AgentSeal aims to close a gap that static scanners leave open by inventorying
the surfaces an AI coding agent **executes** when it opens a repository
(`CLAUDE.md`, `AGENTS.md`, `.cursorrules`, `.claude/settings.json`, hooks,
`SKILL.md`, `.mcp.json`). Behavioral dry-run analysis in a container with no
secrets is planned, but is not implemented yet.

## What works today

| Component | State |
|---|---|
| Multi-provider inventory (11 adapters, 30+ surfaces) | ✅ |
| Path safety: symlink rejection, depth/count budgets, TOCTOU-aware reads | ✅ |
| Encoding detection without guessing (UTF-8/UTF-16/BOM, `binary` fallback) | ✅ |
| Raw + diagnostic digests | ✅ |
| Unicode facts (invisibles, bidi, tags, variation selectors, homoglyphs) | ✅ |
| 25 static YAML rules and findings, with positive/negative fixtures | ✅ |
| Strict v1 config and report baselines | ✅ |
| Console reporter (artifact grouping, severity colors, `--quiet`) | ✅ |
| `agent-lock.json` (raw SHA-256, modes, local review annotations) | ✅ |
| Dry-run sandbox (Docker + strace + MCP probe) | ⛔ |
| Semantic audit, SARIF, GitHub Action | ⛔ |

## Quick start

```bash
pnpm install
pnpm build
node packages/cli/dist/main.js scan /path/to/repo
node packages/cli/dist/main.js scan . --json
node packages/cli/dist/main.js lock /path/to/repo
node packages/cli/dist/main.js verify /path/to/repo
node packages/cli/dist/main.js diff /path/to/old/agent-lock.json /path/to/new/agent-lock.json
node packages/cli/dist/main.js trust CLAUDE.md
node packages/cli/dist/main.js trust --all --yes
```

`lock` writes or atomically refreshes `<root>/agent-lock.json`. It records
relative paths, raw and diagnostic hashes, modes, providers, and initial
`unsigned` trust; it never stores artifact contents. `generatedAt` is the only
field excluded from semantic reproducibility checks, and the lockfile is never
included in its own inventory.

`verify` returns exit code 1 when files have been added, removed, or modified,
and 0 when the inventory matches. Modified files show before/after hashes and
a bounded, escaped preview of the current text; the previous contents are not
stored in the lockfile, so this is not a full before/after diff. The preview
can include sensitive configuration text; avoid publishing verify output to
untrusted CI logs. Incomplete inventories and packs that cannot yet be verified
fail explicitly.

`diff <before> <after>` compares two validated lockfiles and returns exit code 1
when they differ. It ignores `generatedAt`, but includes tool metadata, entry
and pack fields, trust/signatures, and array order; added and removed items show
their 0-based position in the source lockfile. Reordering of items present in
both versions is reported separately.

`trust <path>` marks one unsigned lockfile entry as reviewed;
`trust --all --yes` marks every unsigned entry and requires explicit
confirmation. The reviewer name is read from `git config user.name`.
`reviewed` is a local review annotation, not an authenticated identity or a
cryptographic signature.

## Configuration and baselines

`agentseal.config.json` is loaded from the scan root when present. It must
match the complete, strict v1 shape in
[`docs/contracts-v1.md`](docs/contracts-v1.md); without
the file, conservative defaults are used. CLI values override scalar config
values, while `--include` and `--exclude` add patterns to those in the config.

To adopt the scanner without blocking on existing findings, save a JSON report
and pass it as the baseline:

```bash
node packages/cli/dist/main.js scan . --json > agentseal-baseline.json
node packages/cli/dist/main.js scan . --baseline agentseal-baseline.json
```

The baseline must be a schema-v1 AgentSeal report. Findings with fingerprints
already in that report are suppressed; new findings remain visible. Expired
ignore warnings are never baseline-suppressed. `--json` overrides the
configured reporter and emits the complete report even with `--quiet`.
Console output groups findings by artifact and colors severities only on a TTY;
set `NO_COLOR` to disable colors. `--quiet` omits the summary and clean-scan
message, printing findings only.

## Design decisions worth knowing

- **Symlinks are never followed, not even safe ones.** Node has no `openat(2)`,
  so there is no reliable defence against TOCTOU on intermediate path
  components. A symlink inside a repo is also a signal by itself.
- **`.gitignore` is deliberately ignored.** An ignored file still exists on
  disk and is still executable by the agent. `.claude/settings.local.json` is
  gitignored in most setups and is exactly where persistence hides.
- **Digests are computed over raw bytes.** The normalized digest exists only as
  a diagnostic. Hashing normalized text would let an attack that adds invisible
  characters pass integrity checks.
- **No "effective configuration" is synthesized.** Layers are reported, never
  merged. A wrong merge assumption produces false negatives, the only failure
  mode that makes a security scanner worthless.
- **Encoding is never guessed.** If it is not valid UTF-8 or BOM-tagged UTF-16,
  it is `binary` and content rules are skipped.

## Repository layout

```
packages/core   inventory, text, digest, rules, config, findings and lockfiles
packages/cli    the agentseal command
docs/           plan, frozen contracts, inventory and RPC specs
```

## Documentation

- [`docs/plan.md`](docs/plan.md) — full execution plan
- [`docs/lockfile.md`](docs/lockfile.md) — lockfile format, guarantees and limits
- [`docs/contracts-v1.md`](docs/contracts-v1.md) — frozen types and rule DSL
- [`docs/inventory-v1.md`](docs/inventory-v1.md) — discovery and path safety
- [`docs/sandbox-snapshot.md`](docs/sandbox-snapshot.md) — deterministic sandbox input snapshot
- [`docs/sandbox-runtime.md`](docs/sandbox-runtime.md) — container runtime detection
- [`docs/rpc-v1.md`](docs/rpc-v1.md) — TypeScript ↔ Python engine protocol

## Development

```bash
pnpm typecheck
pnpm test
pnpm build
```

167 passing tests, strict TypeScript (`noUncheckedIndexedAccess`,
`exactOptionalPropertyTypes`), zero `any`.

## License

Apache-2.0.
