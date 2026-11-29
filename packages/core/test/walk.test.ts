import { beforeEach, describe, expect, it, vi } from 'vitest';

const fsMocks = vi.hoisted(() => ({
  readdir: vi.fn(),
  lstat: vi.fn(),
}));

vi.mock('node:fs/promises', async () => {
  const actual = await vi.importActual<typeof import('node:fs/promises')>('node:fs/promises');
  return {
    ...actual,
    readdir: fsMocks.readdir,
    lstat: fsMocks.lstat,
  };
});

import { walk } from '../src/inventory/walk.js';

function fileEntry(name: string) {
  return {
    name,
    isDirectory: () => false,
    isSymbolicLink: () => false,
    isFile: () => true,
  };
}

function directoryEntry(name: string) {
  return {
    name,
    isDirectory: () => true,
    isSymbolicLink: () => false,
    isFile: () => false,
  };
}

describe('walk — special filesystem entries', () => {
  beforeEach(() => {
    fsMocks.readdir.mockReset();
    fsMocks.lstat.mockReset();
  });

  it('skips a character device reported by lstat', async () => {
    fsMocks.readdir.mockResolvedValue([
      {
        name: 'device',
        isDirectory: () => false,
        isSymbolicLink: () => false,
        isFile: () => false,
      },
    ]);
    fsMocks.lstat.mockResolvedValue({
      isDirectory: () => false,
      isSymbolicLink: () => false,
      isFile: () => false,
      isCharacterDevice: () => true,
    });

    const result = await walk('/tmp/agentseal-device-fixture');

    expect(result.files).toHaveLength(0);
    expect(result.skipped).toEqual([{ path: 'device', reason: 'unreadable' }]);
  });

  it('reports an unreadable root directory', async () => {
    fsMocks.readdir.mockRejectedValue(new Error('permission denied'));

    const result = await walk('/tmp/agentseal-unreadable-root');

    expect(result.skipped).toEqual([{ path: '.', reason: 'unreadable' }]);
  });

  it('reports an unreadable nested directory and continues at its parent', async () => {
    fsMocks.readdir
      .mockResolvedValueOnce([directoryEntry('blocked'), fileEntry('safe.md')])
      .mockRejectedValueOnce(new Error('permission denied'));
    fsMocks.lstat.mockResolvedValue({ size: 1, mode: 0o100644 });

    const result = await walk('/tmp/agentseal-readable-root');

    expect(result.skipped).toEqual([{ path: 'blocked', reason: 'unreadable' }]);
    expect(result.files.map((file) => file.relPath)).toEqual(['safe.md']);
    expect(result.truncated).toBe(false);
  });

  it('skips entries when lstat fails during type detection', async () => {
    fsMocks.readdir.mockResolvedValue([
      {
        name: 'vanished',
        isDirectory: () => false,
        isSymbolicLink: () => false,
        isFile: () => false,
      },
    ]);
    fsMocks.lstat.mockRejectedValue(new Error('entry vanished'));

    const result = await walk('/tmp/agentseal-vanished-entry');

    expect(result.skipped).toEqual([{ path: 'vanished', reason: 'unreadable' }]);
  });

  it('skips regular files that disappear before their metadata is read', async () => {
    fsMocks.readdir.mockResolvedValue([fileEntry('vanished.md')]);
    fsMocks.lstat.mockRejectedValue(new Error('file vanished'));

    const result = await walk('/tmp/agentseal-vanished-file');

    expect(result.skipped).toEqual([{ path: 'vanished.md', reason: 'unreadable' }]);
  });

  it('truncates when the total byte budget is exceeded', async () => {
    fsMocks.readdir.mockResolvedValue([fileEntry('large.md')]);
    fsMocks.lstat.mockResolvedValue({ size: 6, mode: 0o100644 });

    const result = await walk('/tmp/agentseal-total-byte-limit', {
      maxFileBytes: 10,
      maxTotalBytes: 5,
    });

    expect(result.files).toHaveLength(0);
    expect(result.truncated).toBe(true);
  });

  it('stops visiting siblings after a nested traversal reaches the file cap', async () => {
    fsMocks.readdir
      .mockResolvedValueOnce([fileEntry('a.md'), directoryEntry('b'), fileEntry('z.md')])
      .mockResolvedValueOnce([fileEntry('nested.md')]);
    fsMocks.lstat.mockResolvedValue({ size: 1, mode: 0o100644 });

    const result = await walk('/tmp/agentseal-nested-file-limit', { maxFiles: 1 });

    expect(result.files.map((file) => file.relPath)).toEqual(['a.md']);
    expect(result.truncated).toBe(true);
  });

  it('truncates when the time budget has expired before traversal', async () => {
    const now = vi.spyOn(Date, 'now');
    now.mockReturnValueOnce(0).mockReturnValueOnce(1);

    try {
      const result = await walk('/tmp/agentseal-expired-time-budget', { timeBudgetMs: 0 });

      expect(result.files).toHaveLength(0);
      expect(result.truncated).toBe(true);
      expect(fsMocks.readdir).not.toHaveBeenCalled();
    } finally {
      now.mockRestore();
    }
  });
});
