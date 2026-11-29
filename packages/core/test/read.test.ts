import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

const redirectedOpen = vi.hoisted(() => ({
  from: undefined as string | undefined,
  to: undefined as string | undefined,
}));

const growOnRead = vi.hoisted(() => ({
  path: undefined as string | undefined,
  appended: undefined as string | undefined,
}));

const openedPaths = vi.hoisted(() => [] as string[]);

vi.mock('node:fs', async () => {
  const actual = await vi.importActual<typeof import('node:fs')>('node:fs');
  return {
    ...actual,
    constants: { ...actual.constants, O_NOFOLLOW: undefined },
  };
});

vi.mock('node:fs/promises', async () => {
  const actual = await vi.importActual<typeof import('node:fs/promises')>('node:fs/promises');
  return {
    ...actual,
    open: async (path: string, flags: number) => {
      const openedPath = path === redirectedOpen.from ? redirectedOpen.to ?? path : path;
      openedPaths.push(openedPath);
      const handle = await actual.open(
        openedPath,
        path === growOnRead.path ? flags | constants.O_RDWR : flags,
      );
      if (path === growOnRead.path) {
        const read = handle.read.bind(handle);
        let grew = false;
        Object.defineProperty(handle, 'read', {
          value: async (buffer: Buffer, offset: number, length: number, position: number | null) => {
            if (!grew) {
              grew = true;
              const appended = Buffer.from(growOnRead.appended ?? '');
              const { size } = await handle.stat();
              await handle.write(appended, 0, appended.length, size);
            }
            return read(buffer, offset, length, position);
          },
        });
      }
      return handle;
    },
  };
});

import { constants } from 'node:fs';
import { mkdtemp, rm, symlink, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join, relative, sep } from 'node:path';
import { readCapped } from '../src/io/read.js';

let root = '';

beforeEach(async () => {
  root = await mkdtemp(join(tmpdir(), 'agentseal-read-'));
});

afterEach(async () => {
  const pathsOutsideRoot = openedPaths.filter((path) => {
    const relativePath = relative(root, path);
    return relativePath === '..' || relativePath.startsWith(`..${sep}`);
  });
  openedPaths.length = 0;
  redirectedOpen.from = undefined;
  redirectedOpen.to = undefined;
  growOnRead.path = undefined;
  growOnRead.appended = undefined;
  await rm(root, { recursive: true, force: true });
  expect(pathsOutsideRoot).toEqual([]);
});

describe('readCapped without O_NOFOLLOW', () => {
  it('reads a regular file', async () => {
    const path = join(root, 'inside.txt');
    await writeFile(path, 'safe');

    await expect(readCapped(path, 10)).resolves.toEqual({
      ok: true,
      bytes: Buffer.from('safe'),
    });
  });

  it('refuses a symlink before opening its target', async () => {
    const target = join(root, 'target.txt');
    const path = join(root, 'link.txt');
    await writeFile(target, 'sensitive');
    await symlink(target, path);

    await expect(readCapped(path, 100)).resolves.toEqual({
      ok: false,
      reason: 'symlink',
    });
    expect(openedPaths).toEqual([]);
  });

  it('rejects a descriptor that does not match the lstat result', async () => {
    const path = join(root, 'inside.txt');
    const redirected = join(root, 'redirected.txt');
    await writeFile(path, 'safe');
    await writeFile(redirected, 'away');
    redirectedOpen.from = path;
    redirectedOpen.to = redirected;

    await expect(readCapped(path, 100)).resolves.toEqual({
      ok: false,
      reason: 'unreadable',
    });
  });

  it('enforces the byte cap when a file grows after opening', async () => {
    const path = join(root, 'growing.txt');
    await writeFile(path, 'small');
    growOnRead.path = path;
    growOnRead.appended = ' and now too large';

    await expect(readCapped(path, 8)).resolves.toEqual({
      ok: false,
      reason: 'size',
    });
  });
});
