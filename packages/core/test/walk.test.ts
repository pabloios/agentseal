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
});
