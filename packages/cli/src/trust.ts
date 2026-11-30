import { execFileSync } from 'node:child_process';
import { join } from 'node:path';
import { loadLockfile, resolveRoot, UsageError, type Lockfile } from '@agentseal/core';
import type { TrustTarget } from './args.js';
import { writeLockfileAtomically } from './lock.js';

const LOCKFILE_NAME = 'agent-lock.json';
const MAX_REVIEWER_LENGTH = 256;

export interface TrustResult {
  readonly paths: readonly string[];
  readonly reviewedBy: string;
  readonly reviewedAt: string;
}

export async function trustLock(
  rootPath: string,
  target: TrustTarget,
  reviewedAt = new Date(),
): Promise<TrustResult> {
  const root = await resolveRoot(rootPath);
  const lockfilePath = join(root, LOCKFILE_NAME);
  const lockfile = await loadLockfile(lockfilePath);
  const reviewedBy = getReviewer(root);
  const timestamp = reviewedAt.toISOString();

  let paths: readonly string[];
  if (target.kind === 'path') {
    const entry = lockfile.entries.find(({ path }) => path === target.path);
    if (entry === undefined) {
      throw new UsageError('TRUST_PATH_NOT_FOUND', 'path is not present in the lockfile');
    }
    if (entry.trust !== 'unsigned') {
      throw new UsageError('TRUST_INVALID_TRANSITION', 'only unsigned entries can be reviewed');
    }
    paths = [entry.path];
  } else {
    paths = lockfile.entries.filter(({ trust }) => trust === 'unsigned').map(({ path }) => path);
  }

  if (paths.length === 0) return { paths, reviewedBy, reviewedAt: timestamp };

  const selectedPaths = new Set(paths);
  const updatedLockfile: Lockfile = {
    ...lockfile,
    entries: lockfile.entries.map((entry) =>
      selectedPaths.has(entry.path)
        ? { ...entry, trust: 'reviewed', reviewedBy, reviewedAt: timestamp }
        : entry,
    ),
  };
  await writeLockfileAtomically(root, updatedLockfile);

  return { paths, reviewedBy, reviewedAt: timestamp };
}

function getReviewer(root: string): string {
  let value: string;
  try {
    value = execFileSync('git', ['config', '--get', 'user.name'], {
      cwd: root,
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'ignore'],
    });
  } catch (error) {
    if (hasExitStatus(error, 1)) {
      throw new UsageError(
        'GIT_USER_NAME_MISSING',
        'git user.name is not configured; set it before reviewing lockfile entries',
      );
    }
    throw error;
  }

  const reviewer = value.replace(/\r?\n$/u, '');
  if (
    reviewer.trim().length === 0 ||
    reviewer.length > MAX_REVIEWER_LENGTH ||
    /[\u0000-\u001f\u007f]/u.test(reviewer)
  ) {
    throw new UsageError('GIT_USER_NAME_INVALID', 'git user.name must be a valid reviewer name');
  }
  return reviewer;
}

function hasExitStatus(error: unknown, status: number): boolean {
  return (
    typeof error === 'object' &&
    error !== null &&
    'status' in error &&
    error.status === status
  );
}
