/**
 * AgentSeal — domain model v1.
 *
 * FROZEN CONTRACT. See docs/contracts-v1.md §2.
 * Changing anything here after v0.1.0 is a breaking change, not a refactor.
 *
 * Invariants enforced everywhere:
 *  - No absolute host paths ever cross this boundary when serialized.
 *  - `sha256` is computed over raw bytes. It is the only digest that verifies.
 *  - Nothing in the model implies "safe"; absence of a finding is not a promise.
 */

// ───────────────────────────────── Vocabularies ─────────────────────────────

export const SEVERITY_ORDER = ['info', 'low', 'medium', 'high', 'critical'] as const;
export type Severity = (typeof SEVERITY_ORDER)[number];

export type Confidence = 'low' | 'medium' | 'high';

export type Surface = 'context' | 'hooks' | 'mcp' | 'permissions' | 'skill' | 'package';

export type ProviderId =
  | 'claude-code'
  | 'cursor'
  | 'codex'
  | 'gemini'
  | 'copilot'
  | 'windsurf'
  | 'continue'
  | 'roo'
  | 'amazon-q'
  | 'antigravity'
  | 'shared'
  | 'unknown';

export type ArtifactKind =
  | 'context'
  | 'hook-config'
  | 'hook-script'
  | 'mcp'
  | 'skill'
  | 'rule'
  | 'permissions'
  | 'unknown';

export type ContextKey =
  | 'artifact'
  | 'content'
  | 'json'
  | 'unicode'
  | 'ast'
  | 'trace'
  | 'mcp'
  | 'registry';

export type Encoding = 'utf-8' | 'utf-16le' | 'utf-16be' | 'latin-1' | 'binary';
export type LineEndings = 'lf' | 'crlf' | 'mixed' | 'none';

// ─────────────────────────────── Artefacts ───────────────────────────────

export interface Digest {
  readonly algorithm: 'sha256';
  /** Lowercase hex, 64 chars. */
  readonly value: string;
}

export interface Artifact {
  /** Path relative to the project root, `/` separated, NFC normalized. Never absolute. */
  readonly path: string;
  readonly kind: ArtifactKind;
  readonly provider: ProviderId;
  /** Raw bytes. The only digest that verifies a lockfile. */
  readonly digest: Digest;
  /** Diagnostic only: NFC + CRLF→LF + no BOM. Never used for verification. */
  readonly digestNormalized: Digest;
  readonly size: number;
  readonly mode: string;
  readonly encoding: Encoding;
  readonly lineEndings: LineEndings;
  readonly bom: boolean;
  readonly symlink: { readonly target: string; readonly resolved: boolean } | null;
}

export interface InventorySkip {
  readonly path: string;
  readonly reason:
    | 'excluded'
    | 'size'
    | 'depth'
    | 'count'
    | 'unreadable'
    | 'symlink-escape'
    | 'symlink-inside';
  /** Only present for symlink skips: the raw link target as stored in the file system. */
  readonly symlinkTarget?: string;
}

export interface InventoryNote {
  readonly path: string;
  readonly note: 'multi-match';
  readonly kinds: readonly ArtifactKind[];
  readonly surfaces: readonly Surface[];
}

export interface InventoryResult {
  /** Absolute, in-memory only. Must never be serialized into a Report. */
  readonly root: string;
  readonly artifacts: readonly Artifact[];
  readonly skipped: readonly InventorySkip[];
  readonly notes: readonly InventoryNote[];
  /** Unicode facts, computed once at discovery time (they need the decoded text). */
  readonly unicode: readonly { readonly path: string; readonly report: UnicodeReport }[];
  /**
   * NFC display path -> real absolute path. Never serialized (a Map stringifies
   * to `{}`), needed because the display path may not be openable on macOS when
   * the file system uses NFD.
   */
  readonly absolutePaths: ReadonlyMap<string, string>;
  /**
   * Decoded text per artifact path (`null` when the file is binary).
   *
   * In memory only: never serialized. Re-reading the file for evaluation would
   * reintroduce a TOCTOU window between the digest and the content rule.
   */
  readonly texts: ReadonlyMap<string, string | null>;
  readonly truncated: boolean;
}

// ─────────────────────────────── Evidence ───────────────────────────────

export type UnicodeKind = 'cf' | 'tag' | 'vs' | 'homoglyph' | 'control';

export type Evidence =
  | {
      readonly type: 'text';
      readonly line: number;
      readonly column: number;
      readonly endLine?: number;
      readonly endColumn?: number;
      readonly excerpt: string;
    }
  | {
      readonly type: 'unicode';
      readonly offset: number;
      readonly codepoint: string;
      readonly kind: UnicodeKind;
      readonly name: string;
    }
  | { readonly type: 'json'; readonly pointer: string; readonly value: string | number | boolean | null }
  | { readonly type: 'trace'; readonly seq: number; readonly kind: string; readonly summary: string }
  | { readonly type: 'ast'; readonly field: string; readonly value: string; readonly line?: number }
  | { readonly type: 'mcp'; readonly step: number; readonly summary: string }
  | { readonly type: 'digest'; readonly before: string; readonly after: string }
  | {
      readonly type: 'registry';
      readonly registry: RegistryName;
      readonly name: string;
      readonly status: RegistryStatus;
      readonly detail?: string;
    };

export type RegistryName = 'npm' | 'pypi' | 'crates';
export type RegistryStatus = 'exists' | 'missing' | 'similar' | 'unknown';

// ─────────────────────────────── Findings ───────────────────────────────

export type FindingSource = 'static' | 'behavioral' | 'semantic' | 'provenance';

export interface Finding {
  /** Stable forever, e.g. "AS-CC-001". */
  readonly ruleId: string;
  readonly severity: Severity;
  readonly confidence: Confidence;
  readonly surface: Surface;
  readonly source: FindingSource;
  readonly artifact: { readonly path: string; readonly provider: ProviderId };
  /** Never empty for severity >= medium. */
  readonly evidence: readonly Evidence[];
  readonly message: string;
  readonly remediation: string;
  readonly mappings: readonly string[];
  /** Stable across line moves: does not include offsets. */
  readonly fingerprint: string;
}

// ──────────────────────────────── Rules ────────────────────────────────

export interface Rule {
  readonly id: string;
  readonly version: 1;
  readonly title: string;
  readonly description?: string;
  readonly severity: Severity;
  readonly confidence: Confidence;
  readonly surface: Surface;
  readonly requires: readonly ContextKey[];
  readonly match: Predicate;
  readonly except?: Predicate;
  readonly remediation: string;
  readonly references?: readonly string[];
  readonly mappings: readonly string[];
  readonly tags?: readonly string[];
  readonly fixtures?: { readonly positive: string; readonly negative: string };
  readonly author?: string;
  readonly since?: string;
  readonly deprecated?: boolean;
}

// ────────────────────────────── Predicates ──────────────────────────────

export type Predicate =
  | { readonly all: readonly Predicate[] }
  | { readonly any: readonly Predicate[] }
  | { readonly not: Predicate }
  | { readonly count: CountPredicate }
  | { readonly path: StringMatch }
  | { readonly content: StringMatch }
  | { readonly json: JsonMatch }
  | { readonly unicode: UnicodeMatch }
  | { readonly trace: TraceMatch }
  | { readonly ast: AstMatch }
  | { readonly mcp: McpMatch }
  | { readonly registry: RegistryMatch }
  | { readonly artifact: ArtifactMatch };

/** Comparators are never nested: composition happens one level above the leaf. */
export type StringMatch =
  | string
  | { readonly equals: string; readonly ignoreCase?: boolean }
  | { readonly contains: string; readonly ignoreCase?: boolean }
  | { readonly startsWith: string; readonly ignoreCase?: boolean }
  | { readonly endsWith: string; readonly ignoreCase?: boolean }
  | { readonly glob: string }
  | { readonly matches: string }
  | { readonly in: readonly string[] };

export interface CountPredicate {
  readonly of: Predicate;
  readonly atLeast: number;
  readonly distinct?: 'path' | 'argv' | 'host' | 'name' | 'tool';
}

export interface JsonMatch {
  readonly pointer: string;
  readonly equals?: string | number | boolean | null;
  readonly exists?: boolean;
  readonly type?: 'string' | 'number' | 'boolean' | 'object' | 'array' | 'null';
  /** Substring for a string value, element membership for an array, value membership for an object. */
  readonly contains?: string | number | boolean | null;
  /** RE2 pattern, evaluated only when the resolved value is a string. */
  readonly matches?: string;
}

export interface UnicodeMatch {
  readonly kind: readonly UnicodeKind[];
  readonly minCount?: number;
  /**
   * Code point names ignored by this rule: legitimate joiners and variation
   * selectors are invisible too, and flagging every emoji sequence would burn
   * the false-positive budget.
   */
  readonly excludeNames?: readonly string[];
}

export type TraceEventKind =
  | 'file.read'
  | 'file.write'
  | 'file.unlink'
  | 'file.rename'
  | 'file.chmod'
  | 'exec'
  | 'net.connect'
  | 'net.dns'
  | 'env.read'
  | 'signal'
  | 'mcp.request'
  | 'mcp.response'
  | 'mcp.anomaly';

export interface TraceMatch {
  readonly kind: TraceEventKind;
  readonly path?: StringMatch;
  readonly argv?: StringMatch;
  readonly host?: StringMatch;
  readonly name?: StringMatch;
  readonly port?: number;
  readonly ipClass?: readonly ('loopback' | 'private' | 'public' | 'metadata' | 'unresolved')[];
  readonly tool?: string;
}

export interface AstMatch {
  readonly field: 'execs' | 'fileReads' | 'fileWrites' | 'networkCalls' | 'envReads' | 'imports';
  readonly value?: StringMatch;
  readonly dynamic?: boolean;
}

export interface McpMatch {
  readonly tool?: string;
  readonly description?: StringMatch;
  readonly inputSchema?: StringMatch;
  readonly annotation?: { readonly name: string; readonly value: boolean };
}

export interface RegistryMatch {
  readonly package?: StringMatch;
  readonly status: readonly RegistryStatus[];
  readonly registry?: RegistryName;
}

export interface ArtifactMatch {
  readonly kind?: readonly ArtifactKind[];
  readonly provider?: readonly ProviderId[];
  readonly sizeGreaterThan?: number;
  readonly encoding?: readonly Encoding[];
}

// ────────────────────────────── Evaluation ──────────────────────────────

export interface TraceEvent {
  readonly seq: number;
  readonly t: number;
  readonly pid: number;
  readonly ppid: number;
  readonly kind: TraceEventKind;
  readonly path?: string;
  readonly argv?: readonly string[];
  readonly cwd?: string;
  readonly host?: string;
  readonly port?: number;
  readonly ipClass?: 'loopback' | 'private' | 'public' | 'metadata' | 'unresolved';
  readonly name?: string;
  readonly method?: string;
  readonly tool?: string;
  readonly count: number;
  readonly truncated?: boolean;
}

export interface UnicodeReport {
  readonly sha256: string;
  readonly encoding: Encoding;
  readonly bom: boolean;
  readonly lineEndings: LineEndings;
  readonly counts: Readonly<Record<UnicodeKind, number>>;
  readonly runs: readonly {
    readonly offset: number;
    readonly codepoint: string;
    readonly kind: UnicodeKind;
    readonly name: string;
    readonly line: number;
    readonly column: number;
    /** Invisible characters are escaped as \u{XXXX} so the fact cannot re-poison a consumer. */
    readonly context: string;
  }[];
  readonly truncated: boolean;
}

export interface AstSummary {
  readonly language: 'python' | 'shell' | 'javascript' | 'typescript';
  readonly sha256: string;
  readonly execs: readonly {
    readonly call: string;
    readonly argv: readonly string[];
    readonly line: number;
    readonly dynamic: boolean;
  }[];
  readonly fileReads: readonly string[];
  readonly fileWrites: readonly string[];
  readonly networkCalls: readonly { readonly host: string; readonly line: number }[];
  readonly envReads: readonly string[];
  readonly imports: readonly string[];
  readonly parseErrors: readonly string[];
  readonly tainted: boolean;
}

export interface McpTranscript {
  readonly transcriptPath: string;
  readonly serverInfo: {
    readonly name: string;
    readonly version: string;
    readonly protocolVersion: string;
  } | null;
  readonly tools: readonly {
    readonly name: string;
    readonly descriptionSha256: string;
    readonly inputSchemaSha256: string;
    readonly annotations?: Readonly<Record<string, boolean>>;
  }[];
  readonly anomalies: readonly {
    readonly kind: string;
    readonly detail: Readonly<Record<string, string | number | boolean>>;
  }[];
}

export interface PackageVerdict {
  readonly registry: RegistryName;
  readonly name: string;
  readonly status: RegistryStatus;
  readonly createdAt?: string;
  readonly monthlyDownloads?: number;
  readonly similarTo?: readonly string[];
}

export interface FactBundle {
  readonly artifact: Artifact;
  readonly content: string | null;
  readonly json: unknown;
  readonly unicode: UnicodeReport | null;
  readonly ast: AstSummary | null;
  readonly trace: readonly TraceEvent[] | null;
  readonly mcp: McpTranscript | null;
  readonly registry: readonly PackageVerdict[] | null;
  readonly available: ReadonlySet<ContextKey>;
}

export interface RuleEvaluation {
  readonly ruleId: string;
  readonly matched: boolean;
  readonly evidence: readonly Evidence[];
  readonly skipped?: {
    readonly reason: 'CONTEXT_UNAVAILABLE' | 'LIMIT_REACHED' | 'NOT_APPLICABLE';
  };
}

// ──────────────────────────────── Report ────────────────────────────────

export type RunMode = 'scan' | 'audit' | 'sandbox' | 'verify';

export interface Degraded {
  readonly capability: 'engine' | 'sandbox' | 'semantic' | 'network' | 'registry';
  readonly reason: string;
  readonly impact: string;
}

export interface Report {
  readonly schemaVersion: '1';
  readonly tool: {
    readonly name: 'agentseal';
    readonly version: string;
    readonly engineVersion: string | null;
  };
  readonly run: {
    readonly id: string;
    readonly startedAt: string;
    readonly durationMs: number;
    readonly mode: RunMode;
    readonly degraded: readonly Degraded[];
  };
  readonly target: { readonly providerHints: readonly ProviderId[] };
  readonly summary: {
    readonly total: number;
    readonly bySeverity: Readonly<Record<Severity, number>>;
    readonly bySource: Readonly<Record<FindingSource, number>>;
    readonly rulesEvaluated: number;
    readonly rulesSkipped: number;
  };
  readonly findings: readonly Finding[];
  readonly skipped: readonly {
    readonly ruleId: string;
    readonly reason: 'CONTEXT_UNAVAILABLE' | 'LIMIT_REACHED' | 'NOT_APPLICABLE';
    readonly detail?: string;
  }[];
  readonly inventorySkips?: readonly {
    readonly path: string;
    readonly reason: InventorySkip['reason'];
  }[];
  readonly lockfile?: LockVerifyResult;
  readonly limits: {
    readonly truncated: boolean;
    readonly artifactsScanned: number;
    readonly bytesRead: number;
  };
}

// ─────────────────────────────── Lockfile ───────────────────────────────

export interface Lockfile {
  readonly lockfileVersion: 1;
  readonly tool: string;
  readonly generatedAt: string;
  readonly entries: readonly LockEntry[];
  readonly packs: readonly LockPack[];
}

export type LockEntryField =
  | 'kind'
  | 'provider'
  | 'sha256'
  | 'sha256Normalized'
  | 'size'
  | 'mode'
  | 'trust'
  | 'reviewedBy'
  | 'reviewedAt'
  | 'signature';

export type LockEntryFieldValue = string | number | LockEntry['signature'] | null;

export interface LockEntryFieldChange {
  readonly field: LockEntryField;
  readonly before: LockEntryFieldValue;
  readonly after: LockEntryFieldValue;
}

export type LockPackField = 'sha256' | 'attestation';

export interface LockPackFieldChange {
  readonly field: LockPackField;
  readonly before: string | null;
  readonly after: string | null;
}

export type LockDiffChange =
  | { readonly type: 'tool-modified'; readonly before: string; readonly after: string }
  | {
      readonly type: 'entries-reordered';
      readonly before: readonly string[];
      readonly after: readonly string[];
    }
  | {
      readonly type: 'entry-added';
      readonly path: string;
      readonly index: number;
      readonly after: LockEntry;
    }
  | {
      readonly type: 'entry-removed';
      readonly path: string;
      readonly index: number;
      readonly before: LockEntry;
    }
  | {
      readonly type: 'entry-modified';
      readonly path: string;
      readonly fields: readonly LockEntryFieldChange[];
    }
  | {
      readonly type: 'packs-reordered';
      readonly before: readonly string[];
      readonly after: readonly string[];
    }
  | {
      readonly type: 'pack-added';
      readonly name: string;
      readonly index: number;
      readonly after: LockPack;
    }
  | {
      readonly type: 'pack-removed';
      readonly name: string;
      readonly index: number;
      readonly before: LockPack;
    }
  | {
      readonly type: 'pack-modified';
      readonly name: string;
      readonly fields: readonly LockPackFieldChange[];
    };

export interface LockDiffResult {
  readonly same: boolean;
  readonly changes: readonly LockDiffChange[];
}

export interface LockEntry {
  readonly path: string;
  readonly kind: ArtifactKind;
  readonly provider: ProviderId;
  readonly sha256: string;
  readonly sha256Normalized: string;
  readonly size: number;
  readonly mode: string;
  readonly trust: 'reviewed' | 'pinned-upstream' | 'unsigned';
  readonly reviewedBy?: string;
  readonly reviewedAt?: string;
  readonly signature: {
    readonly type: 'sigstore' | 'ed25519';
    readonly value: string;
  } | null;
}

export interface LockPack {
  readonly name: string;
  readonly sha256: string;
  readonly attestation?: string;
}

export type LockChange =
  | {
      readonly type: 'modified';
      readonly path: string;
      readonly before: string;
      readonly after: string;
      readonly diff: string;
    }
  | { readonly type: 'added'; readonly path: string; readonly after: string }
  | { readonly type: 'removed'; readonly path: string; readonly before: string }
  | { readonly type: 'untrusted'; readonly path: string; readonly trust: LockEntry['trust'] }
  | {
      readonly type: 'pack-modified';
      readonly name: string;
      readonly before: string;
      readonly after: string;
    }
  | { readonly type: 'pack-missing'; readonly name: string }
  | { readonly type: 'pack-untrusted'; readonly name: string };

export interface LockVerifyResult {
  readonly path: string;
  readonly ok: boolean;
  readonly changes: readonly LockChange[];
  readonly entriesChecked: number;
  readonly packsChecked: number;
}

// ────────────────────────────── Configuration ──────────────────────────────

export interface Config {
  readonly schemaVersion: '1';
  readonly failOn: Severity;
  readonly ignore: readonly {
    readonly ruleId: string;
    readonly paths?: readonly string[];
    /** ISO date. Once expired the ignore is skipped and AS-CONF-001 is emitted. */
    readonly until?: string;
    readonly reason: string;
  }[];
  readonly artifacts: {
    readonly include: readonly string[];
    readonly exclude: readonly string[];
    readonly maxFiles: number;
    readonly maxFileBytes: number;
  };
  readonly sandbox: {
    readonly runtime: 'auto' | 'docker' | 'podman' | 'none';
    readonly timeoutMs: number;
    readonly egress:
      | { readonly mode: 'none' }
      | { readonly mode: 'proxy'; readonly allowDomains: readonly string[] };
  };
  readonly semantic: {
    readonly backend: 'none' | 'ollama' | 'openai-compatible';
    readonly baseUrl?: string;
    readonly model?: string;
    readonly maxArtifacts: number;
  };
  readonly reporters: readonly ('console' | 'json' | 'sarif' | 'markdown')[];
}
