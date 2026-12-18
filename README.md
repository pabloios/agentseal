# LockAgent

[![CI](https://github.com/pabloios/lockagent/actions/workflows/ci.yml/badge.svg)](https://github.com/pabloios/lockagent/actions/workflows/ci.yml)
[![good first issues](https://img.shields.io/github/issues/pabloios/lockagent/good%20first%20issue?label=good%20first%20issues)](https://github.com/pabloios/lockagent/labels/good%20first%20issue)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue)](LICENSE)

_Formerly AgentSeal. Renamed to avoid confusion with an unrelated project of the same name._

**Status: early alpha (`0.1.0-alpha`).** Today this is a static scanner,
lockfile generator and experimental behavioral sandbox: it discovers agent configuration surfaces, evaluates
bundled YAML rules, reports findings and Unicode facts, and supports strict
configuration, report baselines, and lockfiles with local review annotations.
There is no security guarantee. Do not rely on it to protect anything.

LockAgent aims to close a gap that static scanners leave open by inventorying
the surfaces an AI coding agent **executes** when it opens a repository
(`CLAUDE.md`, `AGENTS.md`, `.cursorrules`, `.claude/settings.json`, hooks,
`SKILL.md`, `.mcp.json`). The sandbox runs them in a container with no
secrets and no network.

## Help build it

LockAgent is looking for contributors, including first-timers. Pick an issue
labeled [`good first issue`](https://github.com/pabloios/lockagent/labels/good%20first%20issue)
(docs, new detection rules, tests), comment that you're taking it, and see
[CONTRIBUTING.md](CONTRIBUTING.md). Questions go in
[Discussions](https://github.com/pabloios/lockagent/discussions). English or
Spanish are both welcome. If LockAgent is useful to you, a ⭐ helps others find it.

## What works today

| Component | State |
|---|---|
| Multi-provider inventory (11 adapters, 30+ surfaces) | ✅ |
| Path safety: symlink rejection, depth/count budgets, TOCTOU-aware reads | ✅ |
| Encoding detection without guessing (UTF-8/UTF-16/BOM, `binary` fallback) | ✅ |
| Raw + diagnostic digests | ✅ |
| Unicode facts (invisibles, bidi, tags, variation selectors, homoglyphs) | ✅ |
| 27 static YAML rules and findings, with positive/negative fixtures | ✅ |
| Strict v1 config and report baselines | ✅ |
| Console reporter (artifact grouping, severity colors, `--quiet`) | ✅ |
| `agent-lock.json` (raw SHA-256, modes, local review annotations) | ✅ |
| Dry-run sandbox for commands and Claude Code hooks (Docker + strace) | 🧪 |
| 12 behavioral rules over the sandbox trace | 🧪 |
| Sandbox MCP probe and egress allowlist from the CLI | ⛔ |
| SARIF output (`scan --sarif`), GitHub Action, Claude Code plugin ([docs/ci.md](docs/ci.md)) | 🧪 |
| `audit --packages` (nonexistent or newly published packages, including MCP server packages) and `audit --semantic` (LLM review) | 🧪 |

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

### Behavioral sandbox (experimental)

Download the published image once, then run:

```bash
docker pull ghcr.io/pabloios/lockagent-sandbox:0.1.0-alpha.0@sha256:40f366a1a8074f72875265bb238147f79083e8f13bc3ac882df0a5bc7cefd7ae
```

```bash
node packages/cli/dist/main.js sandbox /path/to/repo -- sh .claude/hooks/example.sh
```

To use your own build, run `make sandbox-image` and pass the digest it prints as
`--image-digest`.

It snapshots the repository, runs the command in a network-less container under
`strace`, lists what it executed, wrote and tried to reach, and reports findings
from the rules in `packages/core/policies/behavioral/`. It exits 1 when one
reaches the configured `failOn` severity. `--hook <event>` (for example
`--hook PreToolUse`) runs the repository's Claude Code command hooks for that
event instead of a command after `--`; hooks receive no input on stdin, and the
image only has `sh` and Python. The workload runs as a
different user than the tracer and cannot write the trace, but a clean trace is
still not proof of safety.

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

## Audit (opt-in, uses the network)

```bash
node packages/cli/dist/main.js audit /path/to/repo --packages
node packages/cli/dist/main.js audit /path/to/repo --semantic --model <ollama-model>
```

`--packages` sends the package names found in agent files to npm, PyPI and
crates.io and reports the ones that do not exist (a private package also shows
up). `--semantic` sends those files, with common secret patterns and your home
path masked, to the model you name: Ollama on localhost by default, or
`--backend openai-compatible --base-url https://…` with `LOCKAGENT_API_KEY`.
The redaction is best effort. The model's findings are capped at `medium`, and a
hostile file can still talk it into reporting nothing.

## Configuration and baselines

`lockagent.config.json` is loaded from the scan root when present. It must
match the complete, strict v1 shape in
[`docs/contracts-v1.md`](docs/contracts-v1.md); without
the file, conservative defaults are used. CLI values override scalar config
values, while `--include` and `--exclude` add patterns to those in the config.

To adopt the scanner without blocking on existing findings, save a JSON report
and pass it as the baseline:

```bash
node packages/cli/dist/main.js scan . --json > lockagent-baseline.json
node packages/cli/dist/main.js scan . --baseline lockagent-baseline.json
```

The baseline must be a schema-v1 LockAgent report. Findings with fingerprints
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
packages/cli    the lockagent command
docs/           plan, frozen contracts, inventory and RPC specs
```

## Documentation

- [`docs/plan.md`](docs/plan.md) — full execution plan
- [`docs/ci.md`](docs/ci.md) — GitHub Action and other CI recipes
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

248 TypeScript tests (plus the Python engine suite), strict TypeScript (`noUncheckedIndexedAccess`,
`exactOptionalPropertyTypes`), zero `any`.

## Contributors

Thanks to everyone who has helped build LockAgent.

[![Contributors](https://contrib.rocks/image?repo=pabloios/lockagent)](https://github.com/pabloios/lockagent/graphs/contributors)

## License

Apache-2.0.

