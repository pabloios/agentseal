import { constants } from 'node:fs';
import { lstat, open } from 'node:fs/promises';

export type ReadFailure = 'symlink' | 'unreadable' | 'size';

export type ReadResult =
  | { readonly ok: true; readonly bytes: Uint8Array }
  | { readonly ok: false; readonly reason: ReadFailure };

/**
 * Read a file with a hard byte ceiling enforced by the stream, not by lstat:
 * the file can grow between the walk and the read.
 *
 * Rejects symlinks with O_NOFOLLOW where available, or verifies the opened
 * descriptor against lstat before reading. Failures are typed so callers can
 * report a skip rather than abort the scan.
 */
export async function readCapped(absPath: string, maxBytes: number): Promise<ReadResult> {
  const noFollow = constants.O_NOFOLLOW;
  const canRefuseSymlinks = noFollow !== undefined && noFollow !== 0;
  const openFlags = constants.O_RDONLY | (noFollow ?? 0);
  let pathIdentity:
    | {
        readonly dev: bigint;
        readonly ino: bigint;
        readonly size: bigint;
        readonly mtimeNs: bigint;
        readonly ctimeNs: bigint;
      }
    | undefined;
  if (!canRefuseSymlinks) {
    try {
      const pathStat = await lstat(absPath, { bigint: true });
      if (pathStat.isSymbolicLink()) return { ok: false, reason: 'symlink' };
      if (!pathStat.isFile()) return { ok: false, reason: 'unreadable' };
      pathIdentity = {
        dev: pathStat.dev,
        ino: pathStat.ino,
        size: pathStat.size,
        mtimeNs: pathStat.mtimeNs,
        ctimeNs: pathStat.ctimeNs,
      };
    } catch {
      return { ok: false, reason: 'unreadable' };
    }
  }

  let handle;
  try {
    handle = await open(absPath, openFlags);
  } catch (error) {
    const code = (error as NodeJS.ErrnoException).code;
    return { ok: false, reason: code === 'ELOOP' ? 'symlink' : 'unreadable' };
  }

  try {
    if (pathIdentity !== undefined) {
      const openedStat = await handle.stat({ bigint: true });
      if (
        !openedStat.isFile() ||
        pathIdentity.ino === 0n ||
        openedStat.dev !== pathIdentity.dev ||
        openedStat.ino !== pathIdentity.ino ||
        openedStat.size !== pathIdentity.size ||
        openedStat.mtimeNs !== pathIdentity.mtimeNs ||
        openedStat.ctimeNs !== pathIdentity.ctimeNs
      ) {
        return { ok: false, reason: 'unreadable' };
      }
    }

    const chunks: Buffer[] = [];
    let total = 0;
    const buffer = Buffer.allocUnsafe(64 * 1024);

    for (;;) {
      const { bytesRead } = await handle.read(buffer, 0, buffer.length, null);
      if (bytesRead === 0) break;
      total += bytesRead;
      if (total > maxBytes) return { ok: false, reason: 'size' };
      chunks.push(Buffer.from(buffer.subarray(0, bytesRead)));
    }

    return { ok: true, bytes: Buffer.concat(chunks) };
  } catch {
    return { ok: false, reason: 'unreadable' };
  } finally {
    await handle.close();
  }
}
