import { constants } from 'node:fs';
import { open } from 'node:fs/promises';

export type ReadFailure = 'symlink' | 'unreadable' | 'size';

export type ReadResult =
  | { readonly ok: true; readonly bytes: Uint8Array }
  | { readonly ok: false; readonly reason: ReadFailure };

/**
 * Read a file with a hard byte ceiling enforced by the stream, not by lstat:
 * the file can grow between the walk and the read.
 *
 * Never follows a symlink. Returns a typed failure instead of throwing, so the
 * caller can report it as a skip rather than abort the scan.
 */
export async function readCapped(absPath: string, maxBytes: number): Promise<ReadResult> {
  const noFollow = constants.O_NOFOLLOW ?? 0;
  let handle;
  try {
    handle = await open(absPath, constants.O_RDONLY | noFollow);
  } catch (error) {
    const code = (error as NodeJS.ErrnoException).code;
    return { ok: false, reason: code === 'ELOOP' ? 'symlink' : 'unreadable' };
  }

  try {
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
