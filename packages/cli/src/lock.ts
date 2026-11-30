import { mkdtemp, rename, rm, writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import {
  buildLockfile,
  discover,
  loadConfig,
  resolveRoot,
  type Lockfile,
} from '@agentseal/core';
import { TOOL_NAME, VERSION } from './version.js';

const LOCKFILE_NAME = 'agent-lock.json';

export async function createLock(rootPath: string, generatedAt = new Date()): Promise<Lockfile> {
  const root = await resolveRoot(rootPath);
  const config = await loadConfig(root);
  const inventory = await discover({
    root,
    include: config.artifacts.include,
    exclude: [...config.artifacts.exclude, LOCKFILE_NAME],
    maxFiles: config.artifacts.maxFiles,
    maxFileBytes: config.artifacts.maxFileBytes,
  });
  const lockfile = buildLockfile(inventory, {
    tool: `${TOOL_NAME}/${VERSION}`,
    generatedAt: generatedAt.toISOString(),
  });
  await writeLockfileAtomically(root, lockfile);

  return lockfile;
}

export async function writeLockfileAtomically(root: string, lockfile: Lockfile): Promise<void> {
  const stagingDirectory = await mkdtemp(join(root, '.agentseal-lock-'));

  try {
    const stagedLockfile = join(stagingDirectory, LOCKFILE_NAME);
    await writeFile(stagedLockfile, `${JSON.stringify(lockfile, null, 2)}\n`, 'utf8');
    await rename(stagedLockfile, join(root, LOCKFILE_NAME));
  } finally {
    await rm(stagingDirectory, { recursive: true, force: true });
  }
}
