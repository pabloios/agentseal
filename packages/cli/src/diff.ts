import {
  diffLockfiles,
  escapeInvisibles,
  loadLockfile,
  type LockDiffChange,
  type LockDiffResult,
  type LockEntry,
  type LockPack,
} from '@agentseal/core';

export async function diffLockfilesAtPaths(
  beforePath: string,
  afterPath: string,
): Promise<LockDiffResult> {
  const before = await loadLockfile(beforePath);
  const after = await loadLockfile(afterPath);
  return diffLockfiles(before, after);
}

export function renderLockDiff(result: LockDiffResult): string {
  if (result.same) return 'Lockfiles are semantically identical.\n';

  const lines = [`Lockfile diff: ${result.changes.length} change(s)`];
  for (const change of result.changes) lines.push(...renderChange(change));
  return `${lines.join('\n')}\n`;
}

function renderChange(change: LockDiffChange): string[] {
  switch (change.type) {
    case 'tool-modified':
      return [`TOOL ${formatValue(change.before)} -> ${formatValue(change.after)}`];
    case 'entries-reordered':
      return [
        'ENTRIES REORDERED',
        `  before: ${formatValue(change.before)}`,
        `  after: ${formatValue(change.after)}`,
      ];
    case 'entry-added':
      return [
        `ENTRY ADDED [index ${change.index}] ${formatValue(change.path)}`,
        ...renderEntry(change.after),
      ];
    case 'entry-removed':
      return [
        `ENTRY REMOVED [index ${change.index}] ${formatValue(change.path)}`,
        ...renderEntry(change.before),
      ];
    case 'entry-modified':
      return [
        `ENTRY MODIFIED ${formatValue(change.path)}`,
        ...change.fields.map(
          ({ field, before, after }) =>
            `  ${field}: ${formatValue(before)} -> ${formatValue(after)}`,
        ),
      ];
    case 'packs-reordered':
      return [
        'PACKS REORDERED',
        `  before: ${formatValue(change.before)}`,
        `  after: ${formatValue(change.after)}`,
      ];
    case 'pack-added':
      return [
        `PACK ADDED [index ${change.index}] ${formatValue(change.name)}`,
        ...renderPack(change.after),
      ];
    case 'pack-removed':
      return [
        `PACK REMOVED [index ${change.index}] ${formatValue(change.name)}`,
        ...renderPack(change.before),
      ];
    case 'pack-modified':
      return [
        `PACK MODIFIED ${formatValue(change.name)}`,
        ...change.fields.map(
          ({ field, before, after }) =>
            `  ${field}: ${formatValue(before)} -> ${formatValue(after)}`,
        ),
      ];
  }
}

function renderEntry(entry: LockEntry): string[] {
  return [
    `  kind: ${formatValue(entry.kind)}`,
    `  provider: ${formatValue(entry.provider)}`,
    `  sha256: ${formatValue(entry.sha256)}`,
    `  sha256Normalized: ${formatValue(entry.sha256Normalized)}`,
    `  size: ${formatValue(entry.size)}`,
    `  mode: ${formatValue(entry.mode)}`,
    `  trust: ${formatValue(entry.trust)}`,
    `  reviewedBy: ${formatValue(entry.reviewedBy ?? null)}`,
    `  reviewedAt: ${formatValue(entry.reviewedAt ?? null)}`,
    `  signature: ${formatValue(entry.signature)}`,
  ];
}

function renderPack(pack: LockPack): string[] {
  return [
    `  sha256: ${formatValue(pack.sha256)}`,
    `  attestation: ${formatValue(pack.attestation ?? null)}`,
  ];
}

function formatValue(value: unknown): string {
  const escaped = JSON.stringify(value, (_key: string, nested: unknown) =>
    typeof nested === 'string' ? escapeTerminalString(nested) : nested,
  );
  return escaped ?? 'undefined';
}

function escapeTerminalString(value: string): string {
  return escapeInvisibles(value).replace(/[\u2028\u2029]/gu, (char) => {
    const codePoint = char.codePointAt(0);
    return codePoint === undefined ? char : `\\u{${codePoint.toString(16).toUpperCase()}}`;
  });
}
