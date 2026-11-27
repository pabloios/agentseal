import type { Finding, Report, Severity } from '@agentseal/core';
import { describe, expect, it } from 'vitest';
import { renderHuman, shouldUseColor, toJsonReport } from '../src/render.js';

function finding(ruleId: string, severity: Severity, path: string, message: string): Finding {
  return {
    ruleId,
    severity,
    confidence: 'high',
    surface: 'context',
    source: 'static',
    artifact: { path, provider: 'claude-code' },
    evidence: [{ type: 'text', line: 1, column: 1, excerpt: 'danger' }],
    message,
    remediation: 'Review the configuration.',
    mappings: ['OWASP-AAI-01'],
    fingerprint: 'a'.repeat(64),
  };
}

const findings = [
  finding('AS-CC-001', 'high', '.claude/settings.json', 'High issue'),
  finding('AS-CC-002', 'medium', '.claude/settings.json', 'Medium issue'),
  finding('AS-CTX-001', 'low', 'CLAUDE.md', 'Low issue'),
];

const report: Report = {
  schemaVersion: '1',
  tool: { name: 'agentseal', version: '0.1.0-test', engineVersion: null },
  run: {
    id: 'run-test',
    startedAt: '2026-01-01T00:00:00.000Z',
    durationMs: 1,
    mode: 'scan',
    degraded: [],
  },
  target: { providerHints: ['claude-code'] },
  summary: {
    total: findings.length,
    bySeverity: { info: 0, low: 1, medium: 1, high: 1, critical: 0 },
    bySource: { static: 3, behavioral: 0, semantic: 0, provenance: 0 },
    rulesEvaluated: 3,
    rulesSkipped: 0,
  },
  findings,
  skipped: [],
  inventorySkips: [],
  limits: { truncated: false, artifactsScanned: 2, bytesRead: 10 },
};

describe('renderHuman', () => {
  it('groups findings under one heading per artifact', () => {
    const output = renderHuman(report, { color: false });

    expect(output.match(/\.claude\/settings\.json \[claude-code\]/g)).toHaveLength(1);
    expect(output.indexOf('High issue')).toBeLessThan(output.indexOf('Medium issue'));
    expect(output).toContain('CLAUDE.md [claude-code]');
  });

  it('colors severity labels when color output is enabled', () => {
    const output = renderHuman(report, { color: true });

    expect(output).toContain('\u001b[31mHIGH    \u001b[39m');
    expect(output).toContain('\u001b[33mMEDIUM  \u001b[39m');
  });

  it('reports skipped inventory paths and reasons', () => {
    const inventorySkips = [
      { path: 'link.md', reason: 'symlink-escape' as const },
      { path: 'large.md', reason: 'size' as const },
    ];
    const output = renderHuman(
      {
        ...report,
        inventorySkips,
      },
      { color: false },
    );
    const serialized = JSON.parse(JSON.stringify(toJsonReport({ ...report, inventorySkips })));

    expect(output).toContain('SKIPPED INVENTORY');
    expect(output).toContain(`${JSON.stringify('link.md')}  symlink-escape`);
    expect(output).toContain(`${JSON.stringify('large.md')}  size`);
    expect(serialized.inventorySkips).toEqual(inventorySkips);
  });

  it('escapes control characters in skipped paths for terminal output', () => {
    const unsafePath = 'line\nnext\u001b[2J';
    const output = renderHuman(
      {
        ...report,
        inventorySkips: [{ path: unsafePath, reason: 'unreadable' }],
      },
      { color: false },
    );

    expect(output).toContain(`${JSON.stringify(unsafePath)}  unreadable`);
    expect(output).not.toContain(unsafePath);
  });

  it('renders older schema-v1 reports without inventory skips', () => {
    const legacyReport = { ...report };
    delete legacyReport.inventorySkips;

    expect(renderHuman(legacyReport, { color: false })).not.toContain('SKIPPED INVENTORY');
  });

  it('quiet output contains findings only and is empty for a clean report', () => {
    const output = renderHuman(report, { quiet: true, color: false });
    const clean = renderHuman(
      { ...report, findings: [], summary: { ...report.summary, total: 0 } },
      { quiet: true, color: false },
    );

    expect(output).not.toContain('providers');
    expect(output).not.toContain('duration');
    expect(output).toContain('High issue');
    expect(clean).toBe('');
  });

  it('enables color only for a TTY without NO_COLOR', () => {
    expect(shouldUseColor(true, undefined)).toBe(true);
    expect(shouldUseColor(false, undefined)).toBe(false);
    expect(shouldUseColor(true, '1')).toBe(false);
  });
});
