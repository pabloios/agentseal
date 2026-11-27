import { lstat, readdir, readlink } from 'node:fs/promises';
import { isAbsolute, join, relative, resolve } from 'node:path';
import type { InventorySkip } from '../types.js';

export interface WalkOptions {
  readonly maxFiles?: number;
  readonly maxFileBytes?: number;
  readonly maxTotalBytes?: number;
  readonly maxDepth?: number;
  readonly timeBudgetMs?: number;
}

export interface WalkedFile {
  readonly absPath: string;
  readonly relPath: string;
  readonly size: number;
  readonly mode: string;
}

export interface WalkResult {
  readonly files: readonly WalkedFile[];
  readonly skipped: readonly InventorySkip[];
  readonly truncated: boolean;
}

const MiB = 1024 * 1024;

/**
 * Walk a tree without ever following a link.
 *
 * Node has no openat(2), so there is no reliable TOCTOU defence for
 * intermediate path components. The robust alternative is to never have
 * intermediate symlinks to resolve: symlinks are recorded and skipped, and
 * every actual open uses O_NOFOLLOW.
 */
export async function walk(root: string, options: WalkOptions = {}): Promise<WalkResult> {
  const maxFiles = options.maxFiles ?? 5000;
  const maxFileBytes = options.maxFileBytes ?? MiB;
  const maxTotalBytes = options.maxTotalBytes ?? 64 * MiB;
  const maxDepth = options.maxDepth ?? 12;
  const timeBudgetMs = options.timeBudgetMs ?? 10_000;

  const files: WalkedFile[] = [];
  const skipped: InventorySkip[] = [];
  const startedAt = Date.now();
  let totalBytes = 0;
  let truncated = false;

  const visit = async (dir: string, relDir: string, depth: number): Promise<void> => {
    if (truncated) return;
    if (Date.now() - startedAt > timeBudgetMs) {
      truncated = true;
      return;
    }

    let entries;
    try {
      entries = await readdir(dir, { withFileTypes: true });
    } catch {
      skipped.push({ path: relDir === '' ? '.' : relDir, reason: 'unreadable' });
      return;
    }

    entries.sort((a, b) => Buffer.compare(Buffer.from(a.name, 'utf8'), Buffer.from(b.name, 'utf8')));

    for (const entry of entries) {
      if (truncated) return;

      const relPath = relDir === '' ? entry.name : `${relDir}/${entry.name}`;
      const displayPath = relPath.normalize('NFC');
      const absPath = join(dir, entry.name);

      let isDir = entry.isDirectory();
      let isLink = entry.isSymbolicLink();
      let isFile = entry.isFile();

      if (!isDir && !isLink && !isFile) {
        try {
          const st = await lstat(absPath);
          isDir = st.isDirectory();
          isLink = st.isSymbolicLink();
          isFile = st.isFile();
        } catch {
          skipped.push({ path: displayPath, reason: 'unreadable' });
          continue;
        }
      }

      if (isLink) {
        let target = '';
        try {
          target = await readlink(absPath);
        } catch {
          // Unreadable link: treat as escaping, never follow.
        }
        const resolved = isAbsolute(target) ? resolve(target) : resolve(dir, target);
        skipped.push({
          path: displayPath,
          reason: isInside(root, resolved) ? 'symlink-inside' : 'symlink-escape',
          symlinkTarget: target,
        });
        continue;
      }

      if (isDir) {
        if (depth + 1 > maxDepth) {
          skipped.push({ path: displayPath, reason: 'depth' });
          continue;
        }
        await visit(absPath, relPath, depth + 1);
        continue;
      }

      if (!isFile) {
        // FIFO, socket, device: opening any of these can block or misbehave.
        skipped.push({ path: displayPath, reason: 'unreadable' });
        continue;
      }

      let size: number;
      let mode: number;
      try {
        const st = await lstat(absPath);
        size = st.size;
        mode = st.mode;
      } catch {
        skipped.push({ path: displayPath, reason: 'unreadable' });
        continue;
      }

      if (size > maxFileBytes) {
        skipped.push({ path: displayPath, reason: 'size' });
        continue;
      }
      if (files.length >= maxFiles) {
        truncated = true;
        return;
      }
      totalBytes += size;
      if (totalBytes > maxTotalBytes) {
        truncated = true;
        return;
      }

      files.push({ absPath, relPath: displayPath, size, mode: formatMode(mode) });
    }
  };

  await visit(root, '', 0);

  return { files, skipped, truncated };
}

/** POSIX-ish mode string. Windows has no execute bit, so 100644 is the floor. */
function formatMode(mode: number): string {
  return (mode & 0o111) !== 0 ? '100755' : '100644';
}

export function isInside(root: string, candidate: string): boolean {
  const rel = relative(root, candidate);
  return rel === '' || (!rel.startsWith('..') && !isAbsolute(rel));
}
