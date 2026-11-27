import {
  SEVERITY_ORDER,
  compareFindings,
  type Evidence,
  type Finding,
  type Report,
  type Severity,
} from '@agentseal/core';
import { TOOL_NAME, VERSION } from './version.js';

export interface RenderHumanOptions {
  readonly quiet?: boolean;
  readonly color?: boolean;
}

const SEVERITY_COLORS: Readonly<Record<Severity, string>> = {
  critical: '91',
  high: '31',
  medium: '33',
  low: '36',
  info: '34',
};

/**
 * The JSON view is the `Report` contract plus one field: the human-facing
 * title of each rule. Consumers keying on `schemaVersion` can ignore it.
 */
export function toJsonReport(report: Report): unknown {
  return {
    ...report,
    tool: { ...report.tool, name: TOOL_NAME, version: VERSION },
  };
}

export function renderHuman(report: Report, options: RenderHumanOptions = {}): string {
  const lines: string[] = [];
  const { summary, run, limits } = report;
  const quiet = options.quiet ?? false;
  const color = options.color ?? shouldUseColor();

  if (!quiet) {
    lines.push(`${TOOL_NAME} ${VERSION} · scan`);
    lines.push('');
    lines.push(`  providers   ${report.target.providerHints.join(', ') || 'none detected'}`);
    lines.push(`  artifacts   ${limits.artifactsScanned}`);
    lines.push(`  rules       ${summary.rulesEvaluated} evaluated, ${summary.rulesSkipped} skipped`);
    lines.push(`  findings    ${formatCounts(summary.bySeverity, color)}`);
    lines.push(`  truncated   ${limits.truncated ? 'YES (results incomplete)' : 'no'}`);
    lines.push(`  duration    ${run.durationMs} ms`);
    lines.push('');
  }

  if (report.findings.length > 0) {
    for (const group of groupByArtifact(report.findings)) {
      const first = group[0];
      if (first === undefined) continue;
      lines.push(`${first.artifact.path} [${first.artifact.provider}]`);
      for (const finding of group) {
        lines.push(...renderFinding(finding, color));
      }
    }
  } else if (!quiet) {
    lines.push('No findings. Absence of findings is not a statement of safety.');
    lines.push('');
  }

  if (!quiet && report.skipped.length > 0) {
    lines.push('SKIPPED RULES');
    for (const skipped of report.skipped) {
      const detail = skipped.detail === undefined ? '' : ` (${skipped.detail})`;
      lines.push(`  ${skipped.ruleId.padEnd(12)} ${skipped.reason}${detail}`);
    }
    lines.push('');
  }

  const inventorySkips = report.inventorySkips ?? [];
  if (!quiet && inventorySkips.length > 0) {
    lines.push('SKIPPED INVENTORY');
    for (const skipped of inventorySkips) {
      lines.push(`  ${JSON.stringify(skipped.path)}  ${skipped.reason}`);
    }
    lines.push('');
  }

  return lines.length === 0 ? '' : `${lines.join('\n')}\n`;
}

export function shouldUseColor(
  isTTY = process.stdout.isTTY === true,
  noColor = process.env['NO_COLOR'],
): boolean {
  return isTTY && (noColor === undefined || noColor === '');
}

function groupByArtifact(findings: readonly Finding[]): Finding[][] {
  const groups = new Map<string, Finding[]>();
  for (const finding of findings) {
    const group = groups.get(finding.artifact.path);
    if (group === undefined) groups.set(finding.artifact.path, [finding]);
    else group.push(finding);
  }

  return [...groups.values()]
    .map((group) => group.sort(compareFindings))
    .sort((a, b) => Buffer.compare(
      Buffer.from(a[0]?.artifact.path ?? '', 'utf8'),
      Buffer.from(b[0]?.artifact.path ?? '', 'utf8'),
    ));
}

function renderFinding(finding: Finding, color: boolean): string[] {
  const lines: string[] = [];
  const tag = finding.severity.toUpperCase().padEnd(8);
  lines.push(`  ${colorize(tag, finding.severity, color)} ${finding.ruleId}  ${finding.message}`);
  for (const evidence of finding.evidence.slice(0, 3)) {
    lines.push(`    ${formatEvidence(evidence)}`);
  }
  if (finding.evidence.length > 3) {
    lines.push(`    … ${finding.evidence.length - 3} more evidence item(s)`);
  }
  lines.push(`    fix: ${oneLine(finding.remediation)}`);
  lines.push('');
  return lines;
}

function formatEvidence(evidence: Evidence): string {
  switch (evidence.type) {
    case 'text':
      return `${evidence.line}:${evidence.column}  ${evidence.excerpt}`;
    case 'unicode':
      return `${evidence.codepoint}  ${evidence.name}`;
    case 'json':
      return `${evidence.pointer} = ${JSON.stringify(evidence.value)}`;
    case 'trace':
      return `#${evidence.seq} ${evidence.kind} ${evidence.summary}`;
    case 'ast':
      return `${evidence.field}: ${evidence.value}`;
    case 'mcp':
      return evidence.summary;
    case 'digest':
      return `${evidence.before} -> ${evidence.after}`;
    case 'registry':
      return `${evidence.registry}:${evidence.name} (${evidence.status})`;
  }
}

function formatCounts(counts: Readonly<Record<Severity, number>>, color: boolean): string {
  const parts = [...SEVERITY_ORDER]
    .reverse()
    .filter((severity) => counts[severity] > 0)
    .map((severity) => colorize(`${counts[severity]} ${severity}`, severity, color));
  const total = Object.values(counts).reduce((sum, value) => sum + value, 0);
  return total === 0 ? 'none' : `${total} (${parts.join(', ')})`;
}

function colorize(text: string, severity: Severity, enabled: boolean): string {
  if (!enabled) return text;
  return `\u001b[${SEVERITY_COLORS[severity]}m${text}\u001b[39m`;
}

function oneLine(text: string): string {
  return text.replace(/\s+/g, ' ').trim();
}
