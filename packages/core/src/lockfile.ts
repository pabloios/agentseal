import type { InventoryResult, Lockfile } from './types.js';

export interface BuildLockfileOptions {
  readonly tool: string;
  readonly generatedAt: string;
}

export function buildLockfile(
  inventory: InventoryResult,
  options: BuildLockfileOptions,
): Lockfile {
  const entries = inventory.artifacts
    .map((artifact) => ({
      path: artifact.path,
      kind: artifact.kind,
      provider: artifact.provider,
      sha256: artifact.digest.value,
      sha256Normalized: artifact.digestNormalized.value,
      size: artifact.size,
      mode: artifact.mode,
      trust: 'unsigned' as const,
      signature: null,
    }))
    .sort((a, b) => Buffer.compare(Buffer.from(a.path, 'utf8'), Buffer.from(b.path, 'utf8')));

  return {
    lockfileVersion: 1,
    tool: options.tool,
    generatedAt: options.generatedAt,
    entries,
    packs: [],
  };
}
