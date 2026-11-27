import { mkdir, mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';

export interface TempProject {
  readonly root: string;
  readonly cleanup: () => Promise<void>;
}

export async function tempProject(): Promise<TempProject> {
  const root = await mkdtemp(join(tmpdir(), 'agentseal-'));
  return {
    root,
    cleanup: async () => {
      await rm(root, { recursive: true, force: true });
    },
  };
}

export async function put(
  root: string,
  relativePath: string,
  content: string | Uint8Array,
): Promise<string> {
  const absolute = join(root, relativePath);
  await mkdir(dirname(absolute), { recursive: true });
  await writeFile(absolute, content);
  return absolute;
}

/** Stable stringify that drops the absolute root, which is machine specific. */
export function canonical(value: unknown): string {
  return JSON.stringify(value, (key, inner) => (key === 'root' ? undefined : inner), 2);
}
