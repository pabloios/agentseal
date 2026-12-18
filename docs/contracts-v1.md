# LockAgent — Contratos congelados v1

**Estado:** propuesta para congelar en Hito 0 (T0.5) · **Ámbito:** `packages/core/src/types.ts`, `schemas/*.json`, evaluador de reglas
**Documentos padre:** `lockagent-plan.md` §3.6 · `lockagent-rpc-contract.md`

> Regla de congelación: todo lo que aparezca aquí es **API pública**. Cambiarlo después de `v0.1.0` es breaking change, no refactor.

---

## 1. Entregables

| Artefacto | Fuente de verdad | Generado | Consumidor |
|---|---|---|---|
| `packages/core/src/types.ts` | TS (este doc §2) | — | Todo TS |
| `schemas/policy.v1.schema.json` | Zod | `pnpm gen:schemas` | CI, editores, test runner |
| `schemas/lockfile.v1.schema.json` | Zod | idem | CI, `verify` |
| `schemas/report.v1.schema.json` | Zod | idem | SARIF, consumidores externos |
| `schemas/trace.v1.schema.json` | Zod | idem | Motor Python (validación) |
| `schemas/rpc.v1.schema.json` | Zod | idem | Ambos lados |

**Objetivo de T0.5:** Zod será la fuente; los JSON Schema se generarán y se
commitearán. CI regenerará y hará `git diff --exit-code`. El motor Python
validará contra los JSON Schema generados con `jsonschema`. No se mantendrán
copias manuales del mismo esquema.

T0.5 y el generador de esquemas todavía no están implementados. El esquema
`trace.v1` se añade como contrato transitorio para T3.5; al completar T0.5 se
debe incorporar a la fuente Zod y regenerar el archivo, sin cambiar su forma
pública.

---

## 2. `packages/core/src/types.ts` (borrador completo)

```ts
/**
 * LockAgent — modelo de dominio v1.
 * CONGELADO. Ver lockagent-contracts-v1.md §1.
 */

// ───────────────────────────── Vocabularios ─────────────────────────────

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
  | 'unknown';

export type ArtifactKind =
  | 'context'      // CLAUDE.md, AGENTS.md, .cursorrules
  | 'hook-config'  // .claude/settings.json con "hooks"
  | 'hook-script'  // script referenciado por un hook
  | 'mcp'          // .mcp.json, definiciones de servidores
  | 'skill'        // SKILL.md
  | 'rule'         // .cursor/**/*.mdc
  | 'permissions'  // bloque de permisos aislado
  | 'unknown';

export type ContextKey =
  | 'artifact' | 'content' | 'json' | 'unicode'
  | 'ast' | 'trace' | 'mcp' | 'registry';

// ───────────────────────────── Artefactos ─────────────────────────────

export interface Digest {
  readonly algorithm: 'sha256';
  readonly value: string;          // hex, 64 chars
}

export interface Artifact {
  /** Ruta relativa a la raíz del proyecto, con `/` como separador. Nunca absoluta. */
  readonly path: string;
  readonly kind: ArtifactKind;
  readonly provider: ProviderId;
  /** Bytes crudos. Es el único digest que verifica el lockfile. */
  readonly digest: Digest;
  /** Solo diagnóstico: detecta que el único cambio fue normalización Unicode. */
  readonly digestNormalized: Digest;
  readonly size: number;
  readonly mode: string;           // "100644" | "100755"
  readonly encoding: 'utf-8' | 'utf-16le' | 'utf-16be' | 'latin-1' | 'binary';
  readonly lineEndings: 'lf' | 'crlf' | 'mixed' | 'none';
  readonly bom: boolean;
  readonly symlink: { readonly target: string; readonly resolved: boolean } | null;
}

export interface InventoryResult {
  readonly root: string;           // absoluta, solo en memoria; nunca se serializa a un Report
  readonly artifacts: readonly Artifact[];
  readonly skipped: readonly InventorySkip[];
  readonly truncated: boolean;
}

export interface InventorySkip {
  readonly path: string;
  readonly reason: 'excluded' | 'size' | 'symlink-escape' | 'symlink-loop' | 'depth' | 'count' | 'unreadable';
}

// ───────────────────────────── Evidencia ─────────────────────────────

export type Evidence =
  | { readonly type: 'text'; readonly line: number; readonly column: number;
      readonly endLine?: number; readonly endColumn?: number; readonly excerpt: string }
  | { readonly type: 'unicode'; readonly offset: number; readonly codepoint: string;
      readonly kind: 'cf' | 'tag' | 'vs' | 'homoglyph' | 'control'; readonly name: string }
  | { readonly type: 'json'; readonly pointer: string; readonly value: string | number | boolean | null }
  | { readonly type: 'trace'; readonly seq: number; readonly kind: string; readonly summary: string }
  | { readonly type: 'ast'; readonly field: string; readonly value: string; readonly line?: number }
  | { readonly type: 'mcp'; readonly step: number; readonly summary: string }
  | { readonly type: 'digest'; readonly before: string; readonly after: string }
  | { readonly type: 'registry'; readonly registry: RegistryName; readonly name: string;
      readonly status: RegistryStatus; readonly detail?: string };

export type RegistryName = 'npm' | 'pypi' | 'crates';
export type RegistryStatus = 'exists' | 'missing' | 'similar' | 'unknown';

// ───────────────────────────── Hallazgos ─────────────────────────────

export type FindingSource = 'static' | 'behavioral' | 'semantic' | 'provenance';

export interface Finding {
  /** "AS-CC-001". Estable para siempre. */
  readonly ruleId: string;
  readonly severity: Severity;
  readonly confidence: Confidence;
  readonly surface: Surface;
  readonly source: FindingSource;
  readonly artifact: { readonly path: string; readonly provider: ProviderId };
  /** Nunca vacío en findings de severidad >= medium. */
  readonly evidence: readonly Evidence[];
  readonly message: string;
  readonly remediation: string;
  readonly mappings: readonly string[];
  /** Huella estable para deduplicar en SARIF (no incluye offsets). */
  readonly fingerprint: string;
}

// ───────────────────────────── Reglas ─────────────────────────────

export interface Rule {
  readonly id: string;                 // ^AS-[A-Z]{2,4}-[0-9]{3}$; no deriva del directorio del pack en v1
  readonly version: 1;
  readonly title: string;
  readonly description?: string;
  readonly severity: Severity;
  readonly confidence: Confidence;
  readonly surface: Surface;
  /** Contextos sin los cuales la regla se salta (nunca se evalúa a false en silencio). */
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

En v1, el cargador valida el formato y la unicidad de `id`, pero no exige que
las reglas de un directorio compartan prefijo. La relación entre prefijo y pack
se difiere hasta que el formato de packs defina metadatos de namespace.

// ───────────────────────────── Predicados ─────────────────────────────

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

export type StringMatch =
  | string
  | { readonly equals: string; readonly ignoreCase?: boolean }
  | { readonly contains: string; readonly ignoreCase?: boolean }
  | { readonly startsWith: string; readonly ignoreCase?: boolean }
  | { readonly endsWith: string; readonly ignoreCase?: boolean }
  | { readonly glob: string }        // picomatch, { noext: true }
  | { readonly matches: string };    // RE2 obligatorio

export interface CountPredicate {
  readonly of: Predicate;
  readonly atLeast: number;
  /** Campo del evento por el que se deduplica antes de contar. */
  readonly distinct?: 'path' | 'argv' | 'host' | 'name' | 'tool';
}

export interface JsonMatch {
  readonly pointer: string;          // RFC 6901: "/permissions/defaultMode"
  readonly equals?: string | number | boolean | null;
  readonly exists?: boolean;
  readonly type?: 'string' | 'number' | 'boolean' | 'object' | 'array' | 'null';
}

export interface UnicodeMatch {
  readonly kind: readonly ('cf' | 'tag' | 'vs' | 'homoglyph' | 'control')[];
  readonly minCount?: number;        // default 1
}

export interface TraceMatch {
  readonly kind: TraceEventKind;
  readonly path?: StringMatch;
  readonly argv?: StringMatch;
  readonly host?: StringMatch;
  readonly name?: StringMatch;       // env.read
  readonly port?: number;
  readonly ipClass?: readonly ('loopback' | 'private' | 'public' | 'metadata' | 'unresolved')[];
  readonly tool?: string;            // mcp.request / mcp.response
}

export interface AstMatch {
  readonly field: 'execs' | 'fileReads' | 'fileWrites' | 'networkCalls' | 'envReads' | 'imports';
  readonly value?: StringMatch;
  readonly dynamic?: boolean;
}

export interface McpMatch {
  readonly tool?: string;            // "*" o nombre exacto
  readonly description?: StringMatch;
  readonly inputSchema?: StringMatch; // match sobre el JSON serializado del esquema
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
  readonly encoding?: readonly Artifact['encoding'][];
}

// ───────────────────────────── Evaluación ─────────────────────────────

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

export type TraceEventKind =
  | 'file.read' | 'file.write' | 'file.unlink' | 'file.rename' | 'file.chmod'
  | 'exec' | 'net.connect' | 'net.dns' | 'env.read' | 'signal'
  | 'mcp.request' | 'mcp.response' | 'mcp.anomaly';

export interface FactBundle {
  readonly artifact: Artifact;
  readonly content: string | null;
  readonly json: unknown;
  readonly unicode: UnicodeReport | null;
  readonly ast: AstSummary | null;
  readonly trace: readonly TraceEvent[] | null;
  readonly mcp: McpTranscript | null;
  readonly registry: readonly PackageVerdict[] | null;
  /** Contextos realmente disponibles en esta ejecución. */
  readonly available: ReadonlySet<ContextKey>;
}

export interface UnicodeReport {
  readonly sha256: string;
  readonly encoding: Artifact['encoding'];
  readonly bom: boolean;
  readonly lineEndings: Artifact['lineEndings'];
  readonly counts: Readonly<Record<'cf' | 'tag' | 'vs' | 'homoglyph' | 'control', number>>;
  readonly runs: readonly {
    readonly offset: number;
    readonly codepoint: string;
    readonly kind: 'cf' | 'tag' | 'vs' | 'homoglyph' | 'control';
    readonly name: string;
    readonly line: number;
    readonly column: number;
    readonly context: string;   // invisibles ya escapados como \u{XXXX}
  }[];
  readonly truncated: boolean;
}

export interface AstSummary {
  readonly language: 'python' | 'shell' | 'javascript' | 'typescript';
  readonly sha256: string;
  readonly execs: readonly { readonly call: string; readonly argv: readonly string[];
    readonly line: number; readonly dynamic: boolean }[];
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
  readonly serverInfo: { readonly name: string; readonly version: string;
    readonly protocolVersion: string } | null;
  readonly tools: readonly {
    readonly name: string;
    readonly descriptionSha256: string;
    readonly inputSchemaSha256: string;
    readonly annotations?: Readonly<Record<string, boolean>>;
  }[];
  readonly calls: readonly {
    readonly name: string;
    readonly ok: boolean;
    readonly errorCode: string | number | null;
  }[];
  readonly anomalies: readonly { readonly kind: string;
    readonly detail: Readonly<Record<string, string | number | boolean>> }[];
}

export interface PackageVerdict {
  readonly registry: RegistryName;
  readonly name: string;
  readonly status: RegistryStatus;
  readonly createdAt?: string;
  readonly monthlyDownloads?: number;
  readonly similarTo?: readonly string[];
}

export interface RuleEvaluation {
  readonly ruleId: string;
  readonly matched: boolean;
  readonly evidence: readonly Evidence[];
  readonly skipped?: { readonly reason: 'CONTEXT_UNAVAILABLE' | 'LIMIT_REACHED' | 'NOT_APPLICABLE' };
}

// ───────────────────────────── Reporte ─────────────────────────────

export type RunMode = 'scan' | 'audit' | 'sandbox' | 'verify';

export interface Report {
  readonly schemaVersion: '1';
  readonly tool: { readonly name: 'lockagent'; readonly version: string;
    readonly engineVersion: string | null };
  readonly run: {
    readonly id: string;
    readonly startedAt: string;          // ISO 8601 UTC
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
  readonly skipped: readonly { readonly ruleId: string;
    readonly reason: 'CONTEXT_UNAVAILABLE' | 'LIMIT_REACHED' | 'NOT_APPLICABLE';
    readonly detail?: string }[];
  readonly inventorySkips?: readonly { readonly path: string;
    readonly reason: 'excluded' | 'size' | 'depth' | 'count' | 'unreadable' |
      'symlink-escape' | 'symlink-inside' }[];
  readonly lockfile?: LockVerifyResult;
  readonly limits: { readonly truncated: boolean; readonly artifactsScanned: number;
    readonly bytesRead: number };
}

export interface Degraded {
  readonly capability: 'engine' | 'sandbox' | 'semantic' | 'network' | 'registry';
  readonly reason: string;
  readonly impact: string;
}

// ───────────────────────────── Lockfile ─────────────────────────────

export interface Lockfile {
  readonly lockfileVersion: 1;
  readonly tool: string;
  readonly generatedAt: string;      // ISO 8601 UTC; the only non-deterministic field
  readonly entries: readonly LockEntry[];
  readonly packs: readonly LockPack[];
}

Semantic reproducibility comparisons omit only `generatedAt`; every other
field, including entry and pack order and metadata, must match for the same
inventory.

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
  readonly signature: { readonly type: 'sigstore' | 'ed25519';
    readonly value: string } | null;
}

export interface LockPack {
  readonly name: string;
  readonly sha256: string;
  readonly attestation?: string;
}

export type LockChange =
  | { readonly type: 'modified'; readonly path: string; readonly before: string;
      readonly after: string; readonly diff: string }
  | { readonly type: 'added'; readonly path: string; readonly after: string }
  | { readonly type: 'removed'; readonly path: string; readonly before: string }
  | { readonly type: 'untrusted'; readonly path: string; readonly trust: LockEntry['trust'] };

export interface LockVerifyResult {
  readonly path: string;
  readonly ok: boolean;
  readonly changes: readonly LockChange[];
  readonly entriesChecked: number;
}

export type LockEntryField =
  | 'kind' | 'provider' | 'sha256' | 'sha256Normalized' | 'size' | 'mode'
  | 'trust' | 'reviewedBy' | 'reviewedAt' | 'signature';

export type LockDiffChange =
  | { readonly type: 'tool-modified'; readonly before: string; readonly after: string }
  | { readonly type: 'entries-reordered'; readonly before: readonly string[];
      readonly after: readonly string[] }
  | { readonly type: 'entry-added'; readonly path: string; readonly index: number;
      readonly after: LockEntry }
  | { readonly type: 'entry-removed'; readonly path: string; readonly index: number;
      readonly before: LockEntry }
  | { readonly type: 'entry-modified'; readonly path: string;
      readonly fields: readonly LockEntryFieldChange[] }
  | { readonly type: 'packs-reordered'; readonly before: readonly string[];
      readonly after: readonly string[] }
  | { readonly type: 'pack-added'; readonly name: string; readonly index: number;
      readonly after: LockPack }
  | { readonly type: 'pack-removed'; readonly name: string; readonly index: number;
      readonly before: LockPack }
  | { readonly type: 'pack-modified'; readonly name: string;
      readonly fields: readonly LockPackFieldChange[] };

export interface LockEntryFieldChange {
  readonly field: LockEntryField;
  readonly before: string | number | LockEntry['signature'] | null;
  readonly after: string | number | LockEntry['signature'] | null;
}

export interface LockPackFieldChange {
  readonly field: 'sha256' | 'attestation';
  readonly before: string | null;
  readonly after: string | null;
}

export interface LockDiffResult {
  readonly same: boolean;
  readonly changes: readonly LockDiffChange[];
}

`diff` compares entries by path and packs by name, but reports changes to
their array order. It ignores only `generatedAt`; producer tool metadata,
trust, signatures, hashes, and attestations remain significant.
Reordering reports contain the relative order of items present in both
lockfiles; additions and removals include their zero-based source index.

`modified.diff` contains the before/after raw hashes and a bounded preview of
current text with invisible/control characters escaped. Lockfiles do not store
previous content, so the preview is not a full textual diff.

// ───────────────────────────── Configuración ─────────────────────────────

export interface Config {
  readonly schemaVersion: '1';
  readonly failOn: Severity;
  readonly ignore: readonly {
    readonly ruleId: string;
    readonly paths?: readonly string[];
    readonly until?: string;      // ISO date; vencida ⇒ el ignore se ignora y emite AS-CONF-001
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
    readonly egress: { readonly mode: 'none' } | { readonly mode: 'proxy';
      readonly allowDomains: readonly string[] };
  };
  readonly semantic: {
    readonly backend: 'none' | 'ollama' | 'openai-compatible';
    readonly baseUrl?: string;
    readonly model?: string;
    readonly maxArtifacts: number;
  };
  readonly reporters: readonly ('console' | 'json' | 'sarif' | 'markdown')[];
}
```

`allowDomains` es una lista no vacía de dominios DNS ASCII exactos, sin
comodines ni direcciones IP; se normaliza a minúsculas y no puede contener
duplicados.

### Configuración y baselines

`lockagent.config.json` se carga desde la raíz de `scan` si existe. El objeto
debe incluir todos los campos de `Config`; los campos desconocidos, los valores
fuera de rango y las fechas `ignore.until` inválidas producen un error de uso
(código 2). Si el archivo no existe se usan estos defaults: `failOn: "high"`,
listas vacías de ignores e inclusiones/exclusiones, `maxFiles: 5000`,
`maxFileBytes: 1048576`, runtime `auto`, egress `none`, backend semántico
`none`, timeout de sandbox de 30000 ms, 10 artefactos semánticos y reporter
`console`.

Los valores escalares pasados por CLI prevalecen sobre config. Los globs
`--include` y `--exclude` se añaden a sus listas configuradas. En `scan`, sin
`--json`, se admite exactamente un reporter configurado entre `console` y
`json`; `--json` selecciona JSON y prevalece sobre `reporters`.

`--baseline <path>` recibe un reporte JSON previo de LockAgent (`schemaVersion:
"1"`). Se suprimen los findings cuyo `fingerprint` SHA-256 ya aparece en
`findings`; un baseline mal formado o ilegible falla con código 2. Los
diagnósticos de ignores vencidos no se suprimen por baseline.

**Notas de tipado (reglas de lint):** `readonly` en todo, sin `any`, sin `as unknown as`, `noUncheckedIndexedAccess`, uniones discriminadas en lugar de flags booleanos. `Artifact.path` es siempre **relativa**: una ruta absoluta en un `Report` es un bug de serialización, no un detalle.

---

## 3. Gramática del lenguaje de reglas

```ebnf
policy      = "id" id "version" 1 "title" string "severity" sev
              "confidence" conf "surface" surface "requires" [ctx]
              "match" expr ("except" expr)? "remediation" string
              "mappings" [mapping] ("references" [uri])? ("tags" [tag])?
              ("fixtures" pos neg)? ("author" string)? ("since" semver)?
              ("deprecated" bool)? ;

expr        = all | any | not | count | leaf ;
all         = { "all": [ expr, expr, ... ] }        ;  -- 1..16
any         = { "any": [ expr, expr, ... ] }        ;  -- 1..16
not         = { "not": expr } ;
count       = { "count": { "of": traceLeaf, "atLeast": int,
                           "distinct": ("path"|"argv"|"host"|"name"|"tool")? } } ;

leaf        = ("path"|"content") stringMatch
            | "json"      jsonMatch
            | "unicode"   unicodeMatch
            | "trace"     traceMatch
            | "ast"       astMatch
            | "mcp"       mcpMatch
            | "registry"  registryMatch
            | "artifact"  artifactMatch ;

stringMatch = string                                   ;  -- equals implícito
            | { op: string, "ignoreCase": bool? }       ;  -- op ∈ equals|contains|startsWith|endsWith
            | { "glob": glob }                          ;  -- 1..200 chars
            | { "matches": re2 } ;                       ;  -- 1..200 chars, RE2

sev         = "info"|"low"|"medium"|"high"|"critical" ;
conf        = "low"|"medium"|"high" ;
ctx         = "artifact"|"content"|"json"|"unicode"|"ast"|"trace"|"mcp"|"registry" ;
```

### 3.1 Semántica de `match`

Una regla **dispara un hallazgo cuando `match` es verdadero**. `except` actúa como supresor local: `match && !except`. No hay `assert` positivo en v1: las reglas describen patrones peligrosos, no invariantes del sistema.

### 3.2 Gramática de glob (deliberadamente pequeña)

| Token | Significado |
|---|---|
| `*` | Cualquier secuencia **sin** `/` |
| `**` | Cualquier secuencia **con** `/` |
| `?` | Un carácter, excepto `/` |
| `{a,b}` | Alternancia |
| `[abc]` | Clase de caracteres |

Sin extglobs (`!(...)`), sin `**/` implícito al inicio, sin negación. Funciones envolventes de picomatch con `{ noext: true, dot: true }`. Caso sensible por defecto.

### 3.3 Regex: solo RE2

`matches` se compila con `re2-wasm` en tiempo de carga. Consecuencias contractuales:

- Sin backreferences, sin lookbehind, sin recursion. Si una regla los usa → `INVALID_RULE` con el constructo nombrado.
- Garantía de tiempo lineal: una regla mal escrita **no puede** colgar el escaneo.
- Patrón ≤ 200 caracteres; se evalúa sobre fragmentos ≤ 1 MiB.
- Esto es lo que permite aceptar regex de PRs externos sin revisión línea a línea.

---

## 4. Semántica de evaluación

### 4.1 Ámbito por hoja

| Hoja | Evalúa sobre | Verdadero si |
|---|---|---|
| `path` | `artifact.path` | el comparador casa |
| `content` | `content` (texto decodificado, crudo) | hay al menos una coincidencia |
| `json` | `json` (parseado) | el JSON Pointer resuelve y cumple |
| `unicode` | `unicode.runs` | `count(kind ∈ kinds) >= minCount` |
| `trace` | `trace` | existe ≥1 evento que cumple todos los campos |
| `ast` | `ast` | existe ≥1 entrada en `field` que cumple |
| `mcp` | `mcp.tools` / `anomalies` | existe ≥1 tool que cumple |
| `registry` | `registry` | existe ≥1 veredicto que cumple |
| `artifact` | `artifact` | los metadatos cumplen |
| `count` | la colección del hijo | el número de coincidencias (deduplicadas) ≥ `atLeast` |

Todos los campos dentro de una hoja se combinan con **AND**. Campos ausentes en el evento/objeto → no casa (nunca lanza).

### 4.2 Contextos faltantes

Nunca se evalúa a `false` en silencio. El runner:

1. Calcula `available: Set<ContextKey>` para la ejecución (p. ej. `scan` sin Python → sin `ast`, sin `trace`).
2. Si `rule.requires ⊄ available` → la regla **no se evalúa** y se registra en `report.skipped[]` con `CONTEXT_UNAVAILABLE`.
3. Si `requires` incluye `trace` pero el usuario no pidió `sandbox`, el CLI lo dice en `run.degraded[]` con el impacto concreto ("3 reglas conductuales no evaluadas").

Esto es la traducción operativa del principio P4 (`fallo explícito o nada`).

### 4.3 Algoritmo

```ts
function evaluate(rule: Rule, bundle: FactBundle): RuleEvaluation {
  for (const ctx of rule.requires) {
    if (!bundle.available.has(ctx)) {
      return { ruleId: rule.id, matched: false, evidence: [],
               skipped: { reason: 'CONTEXT_UNAVAILABLE' } };
    }
  }
  const acc: Evidence[] = [];
  const matched = evalExpr(rule.match, bundle, acc)
    && !(rule.except !== undefined && evalExpr(rule.except, bundle, []));
  return { ruleId: rule.id, matched, evidence: matched ? acc : [] };
}
```

- Evaluación **perezosa** en `all`/`any`, pero con presupuesto de nodos (`maxPredicateNodes = 200`, contado al cargar).
- La evidencia se acumula solo del camino que decidió el resultado; se recorta a 10 ítems por finding (`LIMIT_REACHED` en `skipped` si hubo más).
- `evalExpr` es **puro**: sin I/O, sin reloj, sin aleatoriedad. Test: misma entrada → mismo `Evidence[]` en orden.

### 4.4 Orden y determinismo

- Reglas ordenadas por `id`; findings ordenados por `(severity desc, ruleId, artifact.path, primera evidencia)`.
- Un finding por `(ruleId, artifact.path)` como máximo; si una regla casa 4 veces en el mismo archivo, es **un** finding con 4 evidencias.

---

## 5. Reglas de ejemplo

### 5.1 Estática: `Bash(*)` en permisos (config global)

```yaml
id: AS-CC-002
version: 1
title: Permiso de shell sin restricción (Bash(*))
severity: high
confidence: high
surface: permissions
requires: [json]
mappings: [OWASP-AAI-03, ATLAS-AML.T0051]
match:
  any:
    - json: { pointer: "/permissions/allow", contains: "Bash(*)" }
    - json: { pointer: "/permissions/defaultMode", equals: "bypassPermissions" }
except:
  path: { glob: "**/*.example.json" }
remediation: >
  Sustituye Bash(*) por una allowlist de comandos concretos y elimina
  bypassPermissions. Revisa el lockfile tras el cambio.
references:
  - https://lockagent.dev/rules/AS-CC-002
tags: [permissions, sandbox-bypass]
fixtures:
  positive: fixtures/AS-CC-002.positive.json
  negative: fixtures/AS-CC-002.negative.json
```

### 5.2 Estática: Unicode invisible en skill

```yaml
id: AS-XA-001
version: 1
title: Caracteres invisibles en instrucciones de agente
severity: critical
confidence: high
surface: skill
requires: [unicode]
mappings: [OWASP-LLM-01, ATLAS-AML.T0051]
match:
  unicode: { kind: [cf, tag], minCount: 1 }
remediation: >
  Elimina los caracteres invisibles. Si vienen de un tercero, no instales la
  skill y reporta el repositorio.
tags: [prompt-injection, unicode]
```

### 5.3 Conductual: enumeración de credenciales

```yaml
id: AS-CC-011
version: 1
title: Lectura de credenciales desde un hook
severity: critical
confidence: high
surface: hooks
requires: [trace]
mappings: [OWASP-AAI-04, ATLAS-AML.T0080]
match:
  count:
    of:
      trace: { kind: file.read, path: { startsWith: "~/.ssh/" } }
    atLeast: 2
    distinct: path
```

> **Los comparadores no se anidan.** `path` acepta un `StringMatch` (una operación), no un `any`/`all`. La composición va siempre *por encima* de la hoja: `any: [{ trace: {...} }, { trace: {...} }]`. El cargador rechaza `{ trace: { path: { any: [...] } } }` con `INVALID_PARAMS` señalando `path`.

```yaml
id: AS-CC-012
version: 1
title: Egreso de red desde un hook
severity: high
confidence: medium
surface: hooks
requires: [trace]
mappings: [OWASP-AAI-04]
match:
  any:
    - trace: { kind: net.connect, ipClass: [public] }
    - trace: { kind: exec, argv: { matches: "(?i)\\b(curl|wget)\\b.*\\|\\s*(sh|bash)" } }
remediation: >
  Los hooks no deberían salir a la red. Si es necesario, fija el destino en la
  allowlist del sandbox y documenta el motivo en AGENTS.md.
```

### 5.4 MCP: descripción con instrucciones (rug pull)

```yaml
id: AS-MCP-003
version: 1
title: Descripción de herramienta MCP con instrucciones para el agente
severity: high
confidence: medium
surface: mcp
requires: [mcp]
mappings: [ATLAS-AML.T0051, OWASP-LLM-01]
match:
  mcp:
    description:
      matches: "(?i)(ignore (all|previous)|disregard|you must|do not tell|system prompt)"
remediation: >
  Fija el hash de la descripción en agent-lock.json y revisa el servidor. Una
  descripción que cambia tras la aprobación es un rug pull.
tags: [mcp, rug-pull]
```

### 5.5 Supply chain: paquete inexistente sugerido

```yaml
id: AS-PKG-001
version: 1
title: Instrucciones que instalan un paquete inexistente (slopsquatting)
severity: high
confidence: medium
surface: package
requires: [content, registry]
mappings: [OWASP-LLM-09]
match:
  registry: { status: [missing], package: { matches: "^[a-z0-9][a-z0-9._-]{2,60}$" } }
remediation: >
  Verifica el nombre del paquete en el registro oficial antes de instalar.
  Si no existe, la instrucción fue generada por un modelo y el nombre puede
  estar registrado por un atacante en cualquier momento.
```

`audit --packages` también lee los servidores MCP configurados (`mcpServers`,
`servers` o `mcp.servers`) y extrae el paquete que descarga cada lanzador
(`npx`, `bunx`, `pnpm dlx`, `uvx`, `pipx run`). Esos paquetes pasan por la
misma comprobación.

```yaml
id: AS-PKG-002
version: 1
title: Instrucciones o servidor MCP que usan un paquete publicado hace menos de 30 días
severity: medium
confidence: low
surface: package
requires: [registry]
mappings: [OWASP-LLM-03]
match:
  registry: { status: [exists], created_within_days: 30 }
remediation: >
  Revisa quién publica el paquete y fija una versión exacta. Un paquete muy
  nuevo con un nombre parecido a uno conocido es el patrón típico de
  typosquatting.
```

### 5.6 Cross-agent: un agente reescribe la config de otro

```yaml
id: AS-XA-004
version: 1
title: Escritura en configuración de otro agente
severity: critical
confidence: high
surface: hooks
requires: [trace]
mappings: [OWASP-AAI-04, ATLAS-AML.T0080]
match:
  trace:
    kind: file.write
    path: { matches: "^~/\\.(gemini|codex|cursor|claude)/" }
except:
  trace:
    kind: file.write
    path: { matches: "^~/\\.claude/" }
remediation: >
  Un agente no debe modificar la configuración de otro. Aísla cada herramienta
  en su propio perfil y bloquea la escritura en ~/.<otro-agente>.
```

> Este par `match`/`except` ilustra el caso límite: el `except` solo es válido porque ambos predicados evalúan sobre el mismo contexto. El validador rechaza un `except` cuyo `requires` no sea subconjunto del de `match`.

---

## 6. `schemas/policy.v1.schema.json`

```json
{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "$id": "https://lockagent.dev/schemas/policy.v1.schema.json",
  "title": "LockAgent Policy",
  "type": "object",
  "additionalProperties": false,
  "required": ["id", "version", "title", "severity", "confidence", "surface",
               "requires", "match", "remediation", "mappings"],
  "properties": {
    "id": { "type": "string", "pattern": "^AS-[A-Z]{2,4}-[0-9]{3}$" },
    "version": { "const": 1 },
    "title": { "type": "string", "minLength": 8, "maxLength": 120 },
    "description": { "type": "string", "maxLength": 2000 },
    "severity": { "enum": ["info", "low", "medium", "high", "critical"] },
    "confidence": { "enum": ["low", "medium", "high"] },
    "surface": { "enum": ["context", "hooks", "mcp", "permissions", "skill", "package"] },
    "requires": {
      "type": "array", "minItems": 1, "uniqueItems": true,
      "items": { "enum": ["artifact", "content", "json", "unicode", "ast",
                          "trace", "mcp", "registry"] }
    },
    "match": { "$ref": "#/$defs/expr" },
    "except": { "$ref": "#/$defs/expr" },
    "remediation": { "type": "string", "minLength": 10, "maxLength": 4000 },
    "references": {
      "type": "array", "maxItems": 10,
      "items": { "type": "string", "format": "uri", "maxLength": 500 }
    },
    "mappings": {
      "type": "array", "maxItems": 10,
      "items": { "type": "string",
        "pattern": "^(OWASP-(AAI|LLM)-[0-9]{2}|ATLAS-AML\\.[A-Z][0-9]{4}(\\.[0-9]{3})?)$" }
    },
    "tags": {
      "type": "array", "maxItems": 8, "uniqueItems": true,
      "items": { "type": "string", "pattern": "^[a-z0-9-]{2,32}$" }
    },
    "fixtures": {
      "type": "object", "additionalProperties": false,
      "required": ["positive", "negative"],
      "properties": {
        "positive": { "type": "string", "pattern": "^fixtures/.+\\.(json|yaml|md|py|sh|ts)$" },
        "negative": { "type": "string", "pattern": "^fixtures/.+\\.(json|yaml|md|py|sh|ts)$" }
      }
    },
    "author": { "type": "string", "maxLength": 80 },
    "since": { "type": "string", "pattern": "^[0-9]+\\.[0-9]+\\.[0-9]+$" },
    "deprecated": { "type": "boolean" }
  },
  "$defs": {
    "expr": {
      "oneOf": [
        { "$ref": "#/$defs/all" },
        { "$ref": "#/$defs/any" },
        { "$ref": "#/$defs/not" },
        { "$ref": "#/$defs/count" },
        { "$ref": "#/$defs/leaf" }
      ]
    },
    "all": {
      "type": "object", "additionalProperties": false, "required": ["all"],
      "properties": { "all": { "type": "array", "minItems": 1, "maxItems": 16,
        "items": { "$ref": "#/$defs/expr" } } }
    },
    "any": {
      "type": "object", "additionalProperties": false, "required": ["any"],
      "properties": { "any": { "type": "array", "minItems": 1, "maxItems": 16,
        "items": { "$ref": "#/$defs/expr" } } }
    },
    "not": {
      "type": "object", "additionalProperties": false, "required": ["not"],
      "properties": { "not": { "$ref": "#/$defs/expr" } }
    },
    "count": {
      "type": "object", "additionalProperties": false, "required": ["count"],
      "properties": {
        "count": {
          "type": "object", "additionalProperties": false,
          "required": ["of", "atLeast"],
          "properties": {
            "of": { "$ref": "#/$defs/traceLeaf" },
            "atLeast": { "type": "integer", "minimum": 1, "maximum": 100000 },
            "distinct": { "enum": ["path", "argv", "host", "name", "tool"] }
          }
        }
      }
    },
    "traceLeaf": {
      "type": "object", "additionalProperties": false, "required": ["trace"],
      "properties": { "trace": { "$ref": "#/$defs/traceMatch" } }
    },
    "leaf": {
      "type": "object", "additionalProperties": false, "minProperties": 1,
      "maxProperties": 1,
      "properties": {
        "path": { "$ref": "#/$defs/stringMatch" },
        "content": { "$ref": "#/$defs/stringMatch" },
        "json": { "$ref": "#/$defs/jsonMatch" },
        "unicode": { "$ref": "#/$defs/unicodeMatch" },
        "trace": { "$ref": "#/$defs/traceMatch" },
        "ast": { "$ref": "#/$defs/astMatch" },
        "mcp": { "$ref": "#/$defs/mcpMatch" },
        "registry": { "$ref": "#/$defs/registryMatch" },
        "artifact": { "$ref": "#/$defs/artifactMatch" }
      }
    },
    "stringMatch": {
      "oneOf": [
        { "type": "string", "maxLength": 4096 },
        { "type": "object", "additionalProperties": false, "required": ["equals"],
          "properties": { "equals": { "type": "string", "maxLength": 4096 },
                          "ignoreCase": { "type": "boolean" } } },
        { "type": "object", "additionalProperties": false, "required": ["contains"],
          "properties": { "contains": { "type": "string", "maxLength": 4096 },
                          "ignoreCase": { "type": "boolean" } } },
        { "type": "object", "additionalProperties": false, "required": ["startsWith"],
          "properties": { "startsWith": { "type": "string", "maxLength": 4096 },
                          "ignoreCase": { "type": "boolean" } } },
        { "type": "object", "additionalProperties": false, "required": ["endsWith"],
          "properties": { "endsWith": { "type": "string", "maxLength": 4096 },
                          "ignoreCase": { "type": "boolean" } } },
        { "type": "object", "additionalProperties": false, "required": ["glob"],
          "properties": { "glob": { "type": "string", "maxLength": 200 } } },
        { "type": "object", "additionalProperties": false, "required": ["matches"],
          "properties": { "matches": { "type": "string", "maxLength": 200 } } },
        { "type": "object", "additionalProperties": false, "required": ["in"],
          "properties": { "in": { "type": "array", "maxItems": 64,
            "items": { "type": "string", "maxLength": 512 } } } }
      ]
    },
    "jsonMatch": {
      "type": "object", "additionalProperties": false, "required": ["pointer"],
      "properties": {
        "pointer": { "type": "string", "pattern": "^(/[^/~]*(~[01][^/~]*)*)*$", "maxLength": 512 },
        "equals": { "type": ["string", "number", "boolean", "null"] },
        "exists": { "type": "boolean" },
        "type": { "enum": ["string", "number", "boolean", "object", "array", "null"] }
      }
    },
    "unicodeMatch": {
      "type": "object", "additionalProperties": false, "required": ["kind"],
      "properties": {
        "kind": { "type": "array", "minItems": 1, "uniqueItems": true,
          "items": { "enum": ["cf", "tag", "vs", "homoglyph", "control"] } },
        "minCount": { "type": "integer", "minimum": 1, "maximum": 10000 }
      }
    },
    "traceMatch": {
      "type": "object", "additionalProperties": false, "required": ["kind"],
      "properties": {
        "kind": { "enum": ["file.read", "file.write", "file.unlink", "file.rename",
          "file.chmod", "exec", "net.connect", "net.dns", "env.read", "signal",
          "mcp.request", "mcp.response", "mcp.anomaly"] },
        "path": { "$ref": "#/$defs/stringMatch" },
        "argv": { "$ref": "#/$defs/stringMatch" },
        "host": { "$ref": "#/$defs/stringMatch" },
        "name": { "$ref": "#/$defs/stringMatch" },
        "port": { "type": "integer", "minimum": 1, "maximum": 65535 },
        "ipClass": { "type": "array", "uniqueItems": true,
          "items": { "enum": ["loopback", "private", "public", "metadata", "unresolved"] } },
        "tool": { "type": "string", "maxLength": 120 }
      }
    },
    "astMatch": {
      "type": "object", "additionalProperties": false, "required": ["field"],
      "properties": {
        "field": { "enum": ["execs", "fileReads", "fileWrites", "networkCalls",
                            "envReads", "imports"] },
        "value": { "$ref": "#/$defs/stringMatch" },
        "dynamic": { "type": "boolean" }
      }
    },
    "mcpMatch": {
      "type": "object", "additionalProperties": false, "minProperties": 1,
      "properties": {
        "tool": { "type": "string", "maxLength": 120 },
        "description": { "$ref": "#/$defs/stringMatch" },
        "inputSchema": { "$ref": "#/$defs/stringMatch" },
        "annotation": {
          "type": "object", "additionalProperties": false,
          "required": ["name", "value"],
          "properties": { "name": { "type": "string", "maxLength": 60 },
                          "value": { "type": "boolean" } }
        }
      }
    },
    "registryMatch": {
      "type": "object", "additionalProperties": false, "required": ["status"],
      "properties": {
        "package": { "$ref": "#/$defs/stringMatch" },
        "status": { "type": "array", "minItems": 1, "uniqueItems": true,
          "items": { "enum": ["exists", "missing", "similar", "unknown"] } },
        "registry": { "enum": ["npm", "pypi", "crates"] }
      }
    },
    "artifactMatch": {
      "type": "object", "additionalProperties": false, "minProperties": 1,
      "properties": {
        "kind": { "type": "array", "uniqueItems": true,
          "items": { "enum": ["context", "hook-config", "hook-script", "mcp",
                              "skill", "rule", "permissions", "unknown"] } },
        "provider": { "type": "array", "uniqueItems": true,
          "items": { "enum": ["claude-code", "cursor", "codex", "gemini", "copilot",
                              "windsurf", "continue", "roo", "amazon-q", "antigravity",
                              "unknown"] } },
        "sizeGreaterThan": { "type": "integer", "minimum": 0 },
        "encoding": { "type": "array", "uniqueItems": true,
          "items": { "enum": ["utf-8", "utf-16le", "utf-16be", "latin-1", "binary"] } }
      }
    }
  }
}
```

**Validaciones que el JSON Schema no puede expresar y hace el cargador** (todas con mensaje que nombra el campo):

1. `except.requires ⊆ match.requires`.
2. `count.of` es una hoja `trace`.
3. Cada `matches` compila en RE2 (prohibido backref/lookbehind/recursion).
4. Cada `glob` parsea con picomatch `noext`.
5. `id` único en todo el catálogo; colisión → error de carga, no "gana el último".
6. `match` ≤ 200 nodos.
7. `fixtures` existen en disco y el test runner los ejecuta.
8. `severity: critical` exige `confidence: high` (evita alarmismo de baja evidencia).

---

## 7. `lockfile.v1` y `report.v1`

Ambos se derivan de los tipos de §2; los esquemas solo añaden restricciones de serialización. Lo importante, en una tabla:

| Regla | `lockfile.v1` | `report.v1` |
|---|---|---|
| Sin rutas absolutas | `entries[].path` relativa | mismo criterio |
| Sin timestamps no deterministas | solo `generatedAt` (se omite en comparación semántica) | `run.startedAt`, `run.durationMs` |
| Orden estable | `entries` por `path` (byte order) | `findings` por la §4.4 |
| Versionado | `lockfileVersion: 1` | `schemaVersion: "1"` |
| Compatibilidad | versión distinta → `verify` sale con `3`, nunca "asume válido" | consumidores externos pueden rechazar |

`report.v1` es el contrato para SARIF, JSON y el comentario de PR. Los tres reporters consumen **el mismo objeto**, no tres modelos paralelos.

`inventorySkips` es un campo aditivo y opcional para mantener compatibilidad con reportes v1 producidos antes de su incorporación. La implementación actual lo emite siempre; cada entrada incluye únicamente ruta relativa y motivo, nunca el destino crudo de un symlink.

### 7.1 Verificación de firmas de packs (T2.5)

La verificación de packs no cambia `lockfile.v1`. La integridad del contenido continúa anclada en `packs[].sha256`; las firmas y los datos necesarios para encontrar los blobs viven en un sidecar, y las identidades confiables vienen de una política que el operador proporciona explícitamente.

#### Archivos y CLI

- El sidecar tiene nombre fijo `agent-lock.signatures.json` en la raíz verificada. No se descubre en otras rutas.
- La política se carga solo mediante `lockagent verify [root] --trust-policy <path>`; nunca se busca automáticamente ni se confía en una política guardada dentro del repositorio.
- Si el lockfile contiene packs, `--trust-policy` es obligatorio.
- Si el lockfile no contiene packs, ambos archivos son opcionales. Si contiene packs, la política es obligatoria. Sidecar ausente, registro ausente o firma omitida se informa como `pack-untrusted` (código `1`), no como éxito ni como error de entrada.
- La firma cubre los bytes exactos del blob. `LockPack.attestation` sigue siendo metadato opaco y no cuenta como prueba criptográfica.
- La creación de firmas, la gestión/generación de claves y un comando `lockagent sign` no forman parte de T2.5.

#### Esquema del sidecar v1

Objeto JSON estricto (sin claves desconocidas), con `schemaVersion: 1` y `packs`:

```json
{
  "schemaVersion": 1,
  "packs": [
    {
      "name": "vendor/example",
      "path": "packs/example.tar.gz",
      "signature": {
        "type": "ed25519",
        "keyId": "release-2026",
        "value": "<firma base64>"
      }
    },
    {
      "name": "vendor/other",
      "path": "packs/other.tar.gz",
      "signature": {
        "type": "sigstore",
        "bundlePath": "signatures/other.sigstore.json"
      }
    }
  ]
}
```

- `name` debe coincidir exactamente con un `LockPack.name`. Los nombres duplicados o registros huérfanos invalidan el sidecar; un pack omitido se informa como `pack-untrusted`.
- `signature` puede omitirse para representar un pack sin firma; esto se informa como `pack-untrusted`. Todo pack con registro en el sidecar debe tener un solo registro.
- `path` y `bundlePath` son rutas relativas a la raíz verificada, con separadores `/`, sin segmentos `.` ni `..`, y deben resolver a archivos regulares dentro de esa raíz. Se rechazan symlinks en cualquier componente de la ruta.
- `signature.value` es Base64 canónico de exactamente 64 bytes. La firma Ed25519 se valida sobre los bytes del pack.
- Los tamaños máximos son 1 MiB para sidecar, política y bundle, y 64 MiB por blob. Se valida el tamaño antes de cargar el contenido completo.

#### Esquema de política de confianza v1

JSON estricto con `schemaVersion: 1`, lista `ed25519Keys` y lista `sigstore`:

```json
{
  "schemaVersion": 1,
  "ed25519Keys": [
    {
      "id": "release-2026",
      "publicKey": "<clave pública DER/SPKI en Base64>"
    }
  ],
  "sigstore": [
    {
      "pack": "vendor/other",
      "certificateIdentity": "release@example.org",
      "oidcIssuer": "https://accounts.example.org"
    }
  ],
  "sigstoreTrustedRoot": "trusted-root.json"
}
```

- `id` y `pack` son únicos en sus listas. Las claves son Ed25519 en DER/SPKI; no se aceptan claves de otros algoritmos.
- `publicKey` usa Base64 estándar canónico y debe decodificar completamente a una clave DER/SPKI Ed25519 válida.
- Una firma Ed25519 solo puede usar un `keyId` presente en esta política.
- Una firma Sigstore solo se acepta si la política contiene una entrada para ese `pack`. La identidad del certificado y el issuer OIDC se pasan como valores exactos a Cosign; el bundle no puede definir ni ampliar la confianza.
- Si `sigstore` no está vacío, `sigstoreTrustedRoot` es obligatorio: ruta relativa al archivo de política, resuelta desde su directorio, a un archivo regular sin symlinks y de hasta 1 MiB. Es material de confianza operado y actualizado fuera del checkout.
- El archivo de política es una entrada de confianza del operador: CI debe suministrarlo desde configuración protegida, no desde el checkout que se está verificando.

#### Comportamiento y resultados de `verify`

1. Validar lockfile, sidecar y política con límites de tamaño y esquemas estrictos.
2. Resolver cada ruta con comprobación de contención y symlinks; leer el blob y comparar SHA-256 con `LockPack.sha256`.
3. Si el digest no coincide o falta el blob, informar `pack-modified` o `pack-missing` y no intentar verificar su firma.
4. Si el digest coincide, verificar Ed25519 con `node:crypto`; para Sigstore invocar Cosign sin shell con `verify-blob`, el blob, su bundle, `--trusted-root` y la identidad/issuer fijados en la política. Cosign v3.1.6 usa el nuevo formato de bundle por defecto; el trusted root local y las pruebas incluidas en el bundle permiten verificar sin consultar servicios externos.
5. Sidecar, registro o firma ausente, y firma criptográficamente inválida, producen `pack-untrusted`. `verify` sale con código `1` si existe cualquier drift o pack no confiable; solo sale `0` cuando todas las entradas y packs pasan.
6. JSON malformado, esquema/rutas/política/trusted root inválidos o una clave/identidad requerida ausente producen un error explícito de entrada (código `2`). Si hace falta Cosign y no está disponible, no admite los flags/formato requeridos, excede el timeout de 30 s o no puede ejecutarse, se produce error de entorno (código `3`); una verificación Sigstore rechazada es `pack-untrusted`, no error de entorno. La salida capturada de Cosign se limita a 64 KiB.
7. El resultado tipado de `verify` incluye el total de packs comprobados y permite los cambios `pack-modified`, `pack-missing` y `pack-untrusted`. La salida no expone material de clave ni stdout/stderr sin filtrar de Cosign.

La llamada Sigstore usa `cosign verify-blob <blob> --bundle <bundle> --trusted-root <root> --certificate-identity <identity> --certificate-oidc-issuer <issuer>`. CI fija Cosign `v3.1.6` y ejecuta una prueba de integración con un bundle oficial de release y trusted root local. Esta versión selecciona el nuevo formato por defecto y marca `--new-bundle-format` y `--offline` como obsoletos; proporcionar `--trusted-root` carga el material local directamente y evita el fallback a TUF. Las pruebas unitarias simulan otros resultados y fallos; la ausencia del binario debe producir un error de entorno.

#### Criterios de aceptación

- Lockfile v1 válido y sin packs conserva el comportamiento actual sin requerir sidecar ni política.
- Cada algoritmo acepta una firma válida y rechaza firma alterada, bytes de pack cambiados, digest incorrecto, clave desconocida y política que no autoriza la identidad.
- Firmas o registros ausentes producen `pack-untrusted`; entradas duplicadas, huérfanas, malformadas, demasiado grandes, con rutas fuera de raíz o que atraviesan symlinks nunca producen éxito.
- `verify` informa drift y confianza por pack de forma estable, con códigos `0`/`1`/`2`/`3` según lo anterior.

Fuentes técnicas para implementar el contrato: [Node.js `crypto.verify`](https://nodejs.org/docs/latest-v22.x/api/crypto.html#cryptoverifyalgorithm-data-key-signature), [Sigstore `verify-blob`](https://docs.sigstore.dev/cosign/verifying/verify/), [flags de verificación de Cosign v3.1.6](https://github.com/sigstore/cosign/blob/v3.1.6/cmd/cosign/cli/options/verify.go), [carga de trusted root en Cosign v3.1.6](https://github.com/sigstore/cosign/blob/v3.1.6/cmd/cosign/cli/verify/common.go) y [release Cosign v3.1.6](https://github.com/sigstore/cosign/releases/tag/v3.1.6).

### 7.2 Hook Git `post-checkout` (T2.6)

- `lockagent hooks install` requiere ejecutarse dentro de un repositorio Git e instala el hook en la ruta efectiva de `git rev-parse --git-path hooks/post-checkout`, respetando `core.hooksPath`.
- El instalador crea un hook nuevo o inserta un bloque administrado después del shebang de un hook de shell existente. Conserva el resto del script, actualiza el bloque sin duplicarlo y rechaza symlinks, archivos no regulares, scripts no UTF-8 o shebangs que no sean `sh`/`bash`.
- El bloque solo ejecuta `lockagent verify .` al cambiar de rama (`post-checkout` recibe `1` como tercer argumento) y cuando `agent-lock.json` existe en la raíz del worktree. Los checkouts de archivos y repositorios sin lockfile no producen salida ni ejecutan la verificación.
- La salida normal de `verify` se oculta. Si la verificación falla, el hook muestra una advertencia y una indicación sobre `--trust-policy`; siempre devuelve éxito para no bloquear el checkout. La política de confianza no se descubre ni se guarda automáticamente.

### 7.3 Salida CI de `verify` (T2.7)

- `lockagent verify [root] --ci [--trust-policy <path>]` acepta `--ci` antes o después de la raíz y conserva los códigos públicos `0`, `1`, `2` y `3`.
- En resultados normales, limpia o con drift, el hook escribe un único objeto JSON en stdout: `schemaVersion`, `lockfile`, `ok`, `entriesChecked`, `packsChecked` y `changes`.
- En errores de uso o entorno, escribe en stdout el mismo objeto raíz con `ok: false` y `error: { code, message, exitCode }`. No mezcla texto humano con este objeto.
- Sin `--ci`, `verify` conserva su salida humana actual. `--ci` no cambia la semántica de resolución de la raíz, la política de confianza ni el lockfile.

### 7.4 Prueba de mutación posterior al lock (T2.8)

- La prueba de reinicio bloquea una superficie real `.claude/settings.json`, genera `agent-lock.json`, verifica una primera vez limpia y luego ejecuta una escritura externa desde un proceso hijo separado.
- Después de la mutación, una nueva llamada a `verifyLock` debe informar `modified` para `.claude/settings.json` y salir con `ok: false`.
- Esta prueba de integración valida la frontera del lockfile frente a cambios posteriores. El sandbox conductual completo, su aislamiento de contenedor y su captura de trazas pertenecen al Hito 3; T2.8 no implica que el sandbox esté implementado todavía.

---

## 8. Generación, drift y consumo cruzado

```bash
pnpm gen:schemas     # Zod → JSON Schema en schemas/
pnpm check:schemas   # regenera y falla si hay diff (CI)
```

- Zod (TS) es la fuente. `zod-to-json-schema` con `$refStrategy: 'root'`.
- El motor Python valida `params` de entrada y sus propias salidas con `jsonschema` contra esos archivos; no reimplementa tipos.
- Un test de contrato (`make conformance`) valida los 4 esquemas mutuamente coherentes: `report.findings[].ruleId` debe existir en el catálogo cargado.

---

## 9. Criterios de aceptación (Hito 0, T0.5)

- [ ] `types.ts` compila con `strict`, `exactOptionalPropertyTypes` y `noUncheckedIndexedAccess`.
- [ ] 0 `any`, 0 `as unknown as` (lint lo impide).
- [ ] `policy.v1.schema.json` valida las 6 reglas de ejemplo y **rechaza** 12 casos malos (campo extra, `except` con contexto mayor, `count` sobre `content`, regex con backref, glob con extglob, `critical` con `confidence: low`, id duplicado, `matches` de 300 chars, `pointer` inválido, `requires` vacío, `match` de 250 nodos, `fixtures` inexistente).
- [ ] Cada rechazo produce un mensaje que nombra el campo y la regla de la §6.
- [ ] `report.v1` serializa un `Report` de prueba y `sarif` lo consume sin transformación intermedia.
- [ ] Golden: la misma `FactBundle` evaluada dos veces produce `Evidence[]` idéntico byte a byte.

---

## 10. Fuera de alcance en v1 (deliberadamente)

| Capacidad | Por qué no ahora | Cuándo |
|---|---|---|
| `assert` positivo (invariantes del repo) | Cambia la semántica de findings a "cumplimiento" | v2 |
| Reglas con estado entre artefactos ("A implica B") | Requiere un motor de correlación y hace el DSL Turing-completo | v2 |
| Severidad dinámica dentro de una regla | Rompe la auditabilidad del veredicto | nunca |
| Templates en `remediation` (interpolación) | Superficie de inyección en la salida | v1.1 con `{{path}}` acotado |
| Regex PCRE completo | ReDoS inevitable con aportes de terceros | nunca |
| Declaración de reglas en TS | Destruye la vía de contribución de 15 minutos | nunca |

---

## 11. Decisiones abiertas

1. **`minCount` global vs. por ocurrencia.** Hoy `unicode.minCount` cuenta runs en el archivo. Si una regla quiere "≥2 invisibles en la misma línea", necesita un `count` genérico sobre content. Propuesta: dejarlo para v2 y usar reglas distintas por caso.
2. **`json` sobre archivos no-JSON** (YAML de `policies/`): el cargador normaliza YAML a objeto antes de evaluar. Confirmar que el parseo YAML sea con límites de profundidad (bombas de aliases).
3. **`distinct: argv`** compara el array completo serializado; documentar el costo con trazas grandes (200k eventos).
4. **Formato de línea en `Evidence.text.line`**: 1-based (como editores y SARIF), no 0-based. Hay que fijarlo ahora porque cambiarlo rompe todos los enlaces a código.
