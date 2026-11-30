import type { LockDiffResult } from '@agentseal/core';
import { describe, expect, it } from 'vitest';
import { renderLockDiff } from '../src/diff.js';

describe('renderLockDiff', () => {
  it('reports semantically identical lockfiles clearly', () => {
    expect(renderLockDiff({ same: true, changes: [] })).toBe(
      'Lockfiles are semantically identical.\n',
    );
  });

  it('renders changed fields while escaping terminal and invisible characters', () => {
    const result: LockDiffResult = {
      same: false,
      changes: [
        {
          type: 'entry-modified',
          path: 'CLAUDE\u200b.md',
          fields: [
            { field: 'sha256', before: 'a'.repeat(64), after: 'b'.repeat(64) },
            { field: 'reviewedBy', before: null, after: 'reviewer\n\u001b[2J' },
          ],
        },
      ],
    };

    const output = renderLockDiff(result);

    expect(output).toContain('ENTRY MODIFIED "CLAUDE\\\\u{200B}.md"');
    expect(output).toContain(`sha256: "${'a'.repeat(64)}" -> "${'b'.repeat(64)}"`);
    expect(output).toContain('reviewedBy: null -> "reviewer\\n\\\\u{001B}[2J"');
    expect(output).not.toContain('reviewer\n\u001b');
  });

  it('renders reorder details and zero-based insertion positions', () => {
    const result: LockDiffResult = {
      same: false,
      changes: [
        { type: 'entries-reordered', before: ['A.md', 'B.md'], after: ['B.md', 'A.md'] },
        {
          type: 'entry-added',
          path: 'new.md',
          index: 1,
          after: {
            path: 'new.md',
            kind: 'context',
            provider: 'claude-code',
            sha256: 'a'.repeat(64),
            sha256Normalized: 'a'.repeat(64),
            size: 1,
            mode: '100644',
            trust: 'unsigned',
            signature: null,
          },
        },
        { type: 'packs-reordered', before: ['first', 'second'], after: ['second', 'first'] },
        {
          type: 'pack-added',
          name: 'new-pack',
          index: 0,
          after: { name: 'new-pack', sha256: 'b'.repeat(64) },
        },
      ],
    };

    const output = renderLockDiff(result);

    expect(output).toContain('ENTRIES REORDERED');
    expect(output).toContain('ENTRY ADDED [index 1] "new.md"');
    expect(output).toContain('PACKS REORDERED');
    expect(output).toContain('PACK ADDED [index 0] "new-pack"');
  });
});
