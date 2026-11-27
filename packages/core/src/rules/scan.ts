import { randomUUID } from 'node:crypto';
import {
  SEVERITY_ORDER,
  type Config,
  type Evidence,
  type Finding,
  type InventoryResult,
  type ProviderId,
  type Report,
  type Severity,
} from '../types.js';
import type { CompiledRule } from './compile.js';
import { buildFinding, compareFindings, fingerprintFor } from './findings.js';
import { evaluateRule, factsFor } from './evaluate.js';

export interface EvaluateInventoryOptions {
  readonly rules: readonly CompiledRule[];
  readonly ignore?: readonly Config['ignore'][number][];
  readonly baseline?: ReadonlySet<string>;
  readonly maxEvidence?: number;
  /** Injected for deterministic tests. Defaults to `new Date()`. */
  readonly now?: Date;
  /** Path used for findings that are about the configuration itself. */
  readonly configPath?: string;
}

export interface SkippedRule {
  readonly ruleId: string;
  readonly reason: 'CONTEXT_UNAVAILABLE' | 'LIMIT_REACHED' | 'NOT_APPLICABLE';
  readonly detail?: string;
}

export interface EvaluateInventoryResult {
  readonly findings: readonly Finding[];
  readonly skipped: readonly SkippedRule[];
  readonly rulesEvaluated: number;
  readonly rulesSkipped: number;
}

/**
 * Evaluate every rule against every artifact.
 *
 * Rules are never silently evaluated to `false` when a context is missing; the
 * rule is skipped and the reason reaches the report. A `scan` has no trace,
 * AST, MCP transcript or registry data, so every behavioural rule is skipped
 * here by construction rather than by accident.
 */
export function evaluateInventory(
  inventory: InventoryResult,
  options: EvaluateInventoryOptions,
): EvaluateInventoryResult {
  const now = options.now ?? new Date();
  const maxEvidence = options.maxEvidence ?? 10;
  const artifacts = inventory.artifacts;
  const bundles = artifacts.map((artifact) => factsFor(inventory, artifact));

  const findings: Finding[] = [];
  const skipped: SkippedRule[] = [];
  let rulesEvaluated = 0;

  for (const rule of options.rules) {
    if (rule.rule.deprecated === true) {
      skipped.push({ ruleId: rule.rule.id, reason: 'NOT_APPLICABLE', detail: 'rule is deprecated' });
      continue;
    }

    let evaluated = 0;
    let contextSkipped = 0;
    let limitReached = false;

    for (const bundle of bundles) {
      const evaluation = evaluateRule(rule, bundle, {
        ...(options.maxEvidence !== undefined ? { maxEvidence: options.maxEvidence } : {}),
      });
      if (evaluation.skipped?.reason === 'CONTEXT_UNAVAILABLE') {
        contextSkipped += 1;
        continue;
      }
      evaluated += 1;
      if (evaluation.skipped?.reason === 'LIMIT_REACHED') limitReached = true;
      if (evaluation.matched) {
        findings.push(buildFinding(rule.rule, bundle.artifact, evaluation.evidence));
      }
    }

    if (evaluated > 0) {
      rulesEvaluated += 1;
      if (limitReached) {
        skipped.push({
          ruleId: rule.rule.id,
          reason: 'LIMIT_REACHED',
          detail: `evidence truncated to ${maxEvidence} items`,
        });
      }
      continue;
    }

    if (contextSkipped > 0) {
      skipped.push({
        ruleId: rule.rule.id,
        reason: 'CONTEXT_UNAVAILABLE',
        detail: `requires ${rule.rule.requires.join(', ')}; no artifact provided all of them`,
      });
    }
  }

  const notInBaseline = findings.filter((finding) => !options.baseline?.has(finding.fingerprint));
  const filtered = applyIgnores(
    notInBaseline,
    options.ignore ?? [],
    now,
    options.configPath ?? 'agentseal.config.json',
  );
  filtered.sort(compareFindings);

  return {
    findings: filtered,
    skipped: skipped.sort((a, b) => (a.ruleId < b.ruleId ? -1 : a.ruleId > b.ruleId ? 1 : 0)),
    rulesEvaluated,
    rulesSkipped: options.rules.length - rulesEvaluated,
  };
}

/** A config file that ignores a rule is itself part of the attack surface. */
function expiredIgnoreFinding(entry: Config['ignore'][number], configPath: string): Finding {
  const excerpt = `${entry.ruleId} ignored until ${entry.until ?? ''}`.trim();
  const evidence: readonly Evidence[] = [{ type: 'text', line: 1, column: 1, excerpt }];
  return {
    ruleId: 'AS-CONF-001',
    severity: 'low',
    confidence: 'high',
    surface: 'context',
    source: 'static',
    artifact: { path: configPath, provider: 'unknown' },
    evidence,
    message: 'Entrada de ignore caducada que ya no suprime nada',
    remediation:
      'Elimina la entrada caducada o renueva su fecha `until`. Una supresión expirada da una falsa sensación de cobertura.',
    mappings: ['OWASP-AAI-09'],
    fingerprint: fingerprintFor('AS-CONF-001', configPath, evidence),
  };
}

function applyIgnores(
  findings: readonly Finding[],
  ignore: readonly Config['ignore'][number][],
  now: Date,
  configPath: string,
): Finding[] {
  const today = now.toISOString().slice(0, 10);
  const active: (Config['ignore'][number])[] = [];
  const out: Finding[] = [];

  for (const entry of ignore) {
    if (entry.until === undefined || entry.until >= today) {
      active.push(entry);
      continue;
    }
    // Expired suppressions do not silence anything, and the fact that they
    // lapsed must be visible.
    out.push(expiredIgnoreFinding(entry, configPath));
  }

  for (const finding of findings) {
    const suppressed = active.some(
      (entry) =>
        entry.ruleId === finding.ruleId &&
        (entry.paths === undefined || entry.paths.includes(finding.artifact.path)),
    );
    if (!suppressed) out.push(finding);
  }
  return out;
}

/** True when any finding is at or above the threshold. Drives exit code 1. */
export function failsAt(findings: readonly Finding[], threshold: Severity): boolean {
  const floor = SEVERITY_ORDER.indexOf(threshold);
  return findings.some((finding) => SEVERITY_ORDER.indexOf(finding.severity) >= floor);
}

export interface BuildReportOptions {
  readonly inventory: InventoryResult;
  readonly evaluation: EvaluateInventoryResult;
  readonly providerHints: readonly ProviderId[];
  readonly tool: { readonly name: string; readonly version: string };
  readonly startedAt: Date;
  readonly durationMs: number;
  readonly engineVersion?: string | null;
  readonly runId?: string;
}

export function buildReport(options: BuildReportOptions): Report {
  const { evaluation, inventory } = options;
  const bySeverity: Record<Severity, number> = {
    info: 0,
    low: 0,
    medium: 0,
    high: 0,
    critical: 0,
  };
  const bySource = { static: 0, behavioral: 0, semantic: 0, provenance: 0 };

  for (const finding of evaluation.findings) {
    bySeverity[finding.severity] += 1;
    bySource[finding.source] += 1;
  }

  return {
    schemaVersion: '1',
    tool: {
      name: 'agentseal',
      version: options.tool.version,
      engineVersion: options.engineVersion ?? null,
    },
    run: {
      id: options.runId ?? randomUUID(),
      startedAt: options.startedAt.toISOString(),
      durationMs: options.durationMs,
      mode: 'scan',
      degraded: [],
    },
    target: { providerHints: options.providerHints },
    summary: {
      total: evaluation.findings.length,
      bySeverity,
      bySource,
      rulesEvaluated: evaluation.rulesEvaluated,
      rulesSkipped: evaluation.rulesSkipped,
    },
    findings: evaluation.findings,
    skipped: evaluation.skipped,
    inventorySkips: inventory.skipped.map(({ path, reason }) => ({ path, reason })),
    limits: {
      truncated: inventory.truncated,
      artifactsScanned: inventory.artifacts.length,
      bytesRead: inventory.artifacts.reduce((total, artifact) => total + artifact.size, 0),
    },
  };
}
