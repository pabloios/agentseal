import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

const readMock = vi.hoisted(() => ({ readCapped: vi.fn() }));

vi.mock('../src/io/read.js', () => ({ readCapped: readMock.readCapped }));

import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { discover } from '../src/inventory/discover.js';

let root = '';

beforeEach(async () => {
  readMock.readCapped.mockReset();
  root = await mkdtemp(join(tmpdir(), 'agentseal-discover-read-'));
  await writeFile(join(root, 'CLAUDE.md'), 'content');
});

afterEach(async () => {
  await rm(root, { recursive: true, force: true });
});

describe('discover — read failures', () => {
  it.each([
    { readReason: 'symlink' as const, inventoryReason: 'symlink-escape' },
    { readReason: 'unreadable' as const, inventoryReason: 'unreadable' },
  ])('reports a $readReason read failure as $inventoryReason', async ({
    readReason,
    inventoryReason,
  }) => {
    readMock.readCapped.mockResolvedValue({ ok: false, reason: readReason });

    const result = await discover({ root });

    expect(result.artifacts).toHaveLength(0);
    expect(result.skipped).toEqual([{ path: 'CLAUDE.md', reason: inventoryReason }]);
  });
});
