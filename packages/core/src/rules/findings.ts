import { sha256Text } from '../digest/sha256.js';
import { SEVERITY_ORDER, type Artifact, type Evidence, type Finding, type Rule } from '../types.js';

/**
 * Turn a matched rule into a finding.
 *
 * `fingerprint` must survive a line move (otherwise every formatting commit
 * invalidates a baseline), so it never includes offsets, lines or columns.
 */
export function buildFinding(
  rule: Rule,
  artifact: Artifact,
  evidence: readonly Evidence[],
): Finding {
  return {
    ruleId: rule.id,
    severity: rule.severity,
    confidence: rule.confidence,
    surface: rule.surface,
    source: 'static',
    artifact: { path: artifact.path, provider: artifact.provider },
    evidence,
    message: rule.title,
    remediation: rule.remediation,
    mappings: rule.mappings,
    fingerprint: fingerprintFor(rule.id, artifact.path, evidence),
  };
}

export function fingerprintFor(
  ruleId: string,
  artifactPath: string,
  evidence: readonly Evidence[],
): string {
  const key = evidence.map(stableKey).join('\u0000');
  return sha256Text(`${ruleId}\u0000${artifactPath}\u0000${key}`);
}

function stableKey(evidence: Evidence): string {
  switch (evidence.type) {
    case 'text':
      return `text:${evidence.excerpt}`;
    case 'unicode':
      return `unicode:${evidence.kind}:${evidence.codepoint}:${evidence.name}`;
    case 'json':
      return `json:${evidence.pointer}:${JSON.stringify(evidence.value)}`;
    case 'trace':
      return `trace:${evidence.kind}:${evidence.summary}`;
    case 'ast':
      return `ast:${evidence.field}:${evidence.value}`;
    case 'mcp':
      return `mcp:${evidence.summary}`;
    case 'digest':
      return `digest:${evidence.before}:${evidence.after}`;
    case 'registry':
      return `registry:${evidence.registry}:${evidence.name}:${evidence.status}`;
  }
}

const RANK = new Map(SEVERITY_ORDER.map((severity, index) => [severity, index]));

/**
 * Deterministic order: severity desc, rule id, path, then the first evidence.
 * Two runs over the same tree must produce byte-identical reports.
 */
export function compareFindings(a: Finding, b: Finding): number {
  const bySeverity = (RANK.get(b.severity) ?? 0) - (RANK.get(a.severity) ?? 0);
  if (bySeverity !== 0) return bySeverity;
  if (a.ruleId !== b.ruleId) return a.ruleId < b.ruleId ? -1 : 1;
  if (a.artifact.path !== b.artifact.path) {
    return Buffer.compare(Buffer.from(a.artifact.path, 'utf8'), Buffer.from(b.artifact.path, 'utf8'));
  }
  const aKey = a.evidence.map(stableKey).join('\u0001');
  const bKey = b.evidence.map(stableKey).join('\u0001');
  return aKey === bKey ? 0 : aKey < bKey ? -1 : 1;
}
