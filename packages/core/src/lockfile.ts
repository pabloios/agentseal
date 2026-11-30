import { lstat } from 'node:fs/promises';
import { UsageError } from './errors.js';
import { readCapped } from './io/read.js';
import type {
  InventoryResult,
  LockDiffChange,
  LockDiffResult,
  LockEntry,
  LockEntryField,
  LockEntryFieldChange,
  LockEntryFieldValue,
  Lockfile,
  LockPack,
  LockPackField,
  LockPackFieldChange,
} from './types.js';

const MAX_LOCKFILE_BYTES = 5 * 1024 * 1024;
const MAX_LOCK_ENTRIES = 5000;
const HASH = /^[a-f0-9]{64}$/;
const ARTIFACT_KINDS = [
  'context',
  'hook-config',
  'hook-script',
  'mcp',
  'skill',
  'rule',
  'permissions',
  'unknown',
] as const;
const TRUST_LEVELS = ['reviewed', 'pinned-upstream', 'unsigned'] as const;
const SIGNATURE_TYPES = ['sigstore', 'ed25519'] as const;
const ENTRY_DIFF_FIELDS: readonly LockEntryField[] = [
  'kind',
  'provider',
  'sha256',
  'sha256Normalized',
  'size',
  'mode',
  'trust',
  'reviewedBy',
  'reviewedAt',
  'signature',
];
const PACK_DIFF_FIELDS: readonly LockPackField[] = ['sha256', 'attestation'];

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
    .sort((a, b) => compareUtf8(a.path, b.path));

  return {
    lockfileVersion: 1,
    tool: options.tool,
    generatedAt: options.generatedAt,
    entries,
    packs: [],
  };
}

export function diffLockfiles(before: Lockfile, after: Lockfile): LockDiffResult {
  const changes: LockDiffChange[] = [];
  if (before.tool !== after.tool) {
    changes.push({ type: 'tool-modified', before: before.tool, after: after.tool });
  }

  const beforeEntries = new Map(
    before.entries.map((entry, index) => [entry.path, { entry, index }]),
  );
  const afterEntries = new Map(
    after.entries.map((entry, index) => [entry.path, { entry, index }]),
  );
  const beforeCommonPaths = before.entries
    .map((entry) => entry.path)
    .filter((path) => afterEntries.has(path));
  const afterCommonPaths = after.entries
    .map((entry) => entry.path)
    .filter((path) => beforeEntries.has(path));
  if (!sameSequence(beforeCommonPaths, afterCommonPaths)) {
    changes.push({
      type: 'entries-reordered',
      before: beforeCommonPaths,
      after: afterCommonPaths,
    });
  }
  const entryPaths = [...new Set([...beforeEntries.keys(), ...afterEntries.keys()])].sort(compareUtf8);
  for (const path of entryPaths) {
    const previous = beforeEntries.get(path);
    const current = afterEntries.get(path);
    if (previous === undefined && current !== undefined) {
      changes.push({ type: 'entry-added', path, index: current.index, after: current.entry });
    } else if (previous !== undefined && current === undefined) {
      changes.push({ type: 'entry-removed', path, index: previous.index, before: previous.entry });
    } else if (previous !== undefined && current !== undefined) {
      const fields = diffEntryFields(previous.entry, current.entry);
      if (fields.length > 0) changes.push({ type: 'entry-modified', path, fields });
    }
  }

  const beforePacks = new Map(before.packs.map((pack, index) => [pack.name, { pack, index }]));
  const afterPacks = new Map(after.packs.map((pack, index) => [pack.name, { pack, index }]));
  const beforeCommonPacks = before.packs
    .map((pack) => pack.name)
    .filter((name) => afterPacks.has(name));
  const afterCommonPacks = after.packs
    .map((pack) => pack.name)
    .filter((name) => beforePacks.has(name));
  if (!sameSequence(beforeCommonPacks, afterCommonPacks)) {
    changes.push({
      type: 'packs-reordered',
      before: beforeCommonPacks,
      after: afterCommonPacks,
    });
  }
  const packNames = [...new Set([...beforePacks.keys(), ...afterPacks.keys()])].sort(compareUtf8);
  for (const name of packNames) {
    const previous = beforePacks.get(name);
    const current = afterPacks.get(name);
    if (previous === undefined && current !== undefined) {
      changes.push({ type: 'pack-added', name, index: current.index, after: current.pack });
    } else if (previous !== undefined && current === undefined) {
      changes.push({ type: 'pack-removed', name, index: previous.index, before: previous.pack });
    } else if (previous !== undefined && current !== undefined) {
      const fields = diffPackFields(previous.pack, current.pack);
      if (fields.length > 0) changes.push({ type: 'pack-modified', name, fields });
    }
  }

  return { same: changes.length === 0, changes };
}

function diffEntryFields(before: LockEntry, after: LockEntry): LockEntryFieldChange[] {
  const changes: LockEntryFieldChange[] = [];
  for (const field of ENTRY_DIFF_FIELDS) {
    const previous = before[field] ?? null;
    const current = after[field] ?? null;
    if (!sameFieldValue(previous, current)) {
      changes.push({ field, before: previous, after: current });
    }
  }
  return changes;
}

function diffPackFields(before: LockPack, after: LockPack): LockPackFieldChange[] {
  const changes: LockPackFieldChange[] = [];
  for (const field of PACK_DIFF_FIELDS) {
    const previous = before[field] ?? null;
    const current = after[field] ?? null;
    if (previous !== current) changes.push({ field, before: previous, after: current });
  }
  return changes;
}

function sameFieldValue(before: LockEntryFieldValue, after: LockEntryFieldValue): boolean {
  if (typeof before === 'object' && typeof after === 'object') {
    if (before === null || after === null) return before === after;
    return before.type === after.type && before.value === after.value;
  }
  return before === after;
}

function compareUtf8(left: string, right: string): number {
  return Buffer.compare(Buffer.from(left, 'utf8'), Buffer.from(right, 'utf8'));
}

function sameSequence(left: readonly string[], right: readonly string[]): boolean {
  return left.length === right.length && left.every((value, index) => value === right[index]);
}

export async function loadLockfile(path: string): Promise<Lockfile> {
  let stats;
  try {
    stats = await lstat(path);
  } catch (error) {
    if (isMissing(error)) {
      throw new UsageError('LOCKFILE_MISSING', `lockfile not found: ${path}`);
    }
    throw new UsageError('LOCKFILE_UNREADABLE', `cannot inspect lockfile ${path}`);
  }
  if (stats.isSymbolicLink() || !stats.isFile()) {
    throw new UsageError('LOCKFILE_UNREADABLE', `lockfile must be a regular file: ${path}`);
  }

  const result = await readCapped(path, MAX_LOCKFILE_BYTES);
  if (!result.ok) {
    const reason = result.reason === 'size' ? 'exceeds the size limit' : result.reason;
    throw new UsageError('LOCKFILE_UNREADABLE', `cannot read lockfile ${path}: ${reason}`);
  }

  let value: unknown;
  try {
    value = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(result.bytes)) as unknown;
  } catch (error) {
    throw new UsageError(
      'LOCKFILE_INVALID',
      `lockfile must contain valid UTF-8 JSON (${path}): ${
        error instanceof Error ? error.message : String(error)
      }`,
    );
  }
  return parseLockfile(value, path);
}

function parseLockfile(value: unknown, source: string): Lockfile {
  const object = record(value, source);
  exactKeys(object, ['lockfileVersion', 'tool', 'generatedAt', 'entries', 'packs'], source);
  if (object['lockfileVersion'] !== 1) invalid(source, 'lockfileVersion must be 1');
  const tool = nonEmptyString(object['tool'], `${source}.tool`, 256);
  const generatedAt = nonEmptyString(object['generatedAt'], `${source}.generatedAt`, 32);
  if (!isIsoTimestamp(generatedAt)) invalid(`${source}.generatedAt`, 'must be an ISO 8601 UTC timestamp');

  const entries = array(object['entries'], `${source}.entries`, MAX_LOCK_ENTRIES).map(
    (entry, index) => parseEntry(entry, `${source}.entries[${index}]`),
  );
  const paths = new Set<string>();
  for (const entry of entries) {
    if (paths.has(entry.path)) invalid(`${source}.entries`, `duplicate path "${entry.path}"`);
    paths.add(entry.path);
  }
  const packs = array(object['packs'], `${source}.packs`, MAX_LOCK_ENTRIES).map((pack, index) =>
    parsePack(pack, `${source}.packs[${index}]`),
  );
  const packNames = new Set<string>();
  for (const pack of packs) {
    if (packNames.has(pack.name)) invalid(`${source}.packs`, `duplicate pack name "${pack.name}"`);
    packNames.add(pack.name);
  }

  return { lockfileVersion: 1, tool, generatedAt, entries, packs };
}

function parseEntry(value: unknown, path: string): Lockfile['entries'][number] {
  const object = record(value, path);
  exactKeys(
    object,
    [
      'path',
      'kind',
      'provider',
      'sha256',
      'sha256Normalized',
      'size',
      'mode',
      'trust',
      'reviewedBy',
      'reviewedAt',
      'signature',
    ],
    path,
  );
  const artifactPath = nonEmptyString(object['path'], `${path}.path`, 4096);
  if (
    artifactPath.startsWith('/') ||
    /^[A-Za-z]:/u.test(artifactPath) ||
    artifactPath.includes('\\') ||
    artifactPath.includes('\0') ||
    artifactPath.normalize('NFC') !== artifactPath ||
    artifactPath.split('/').some((part) => part === '' || part === '.' || part === '..')
  ) {
    invalid(`${path}.path`, 'must be a normalized relative path');
  }

  const kind = enumValue(object['kind'], ARTIFACT_KINDS, `${path}.kind`);
  const provider = parseProvider(object['provider'], `${path}.provider`);
  const sha256 = hash(object['sha256'], `${path}.sha256`);
  const sha256Normalized = hash(object['sha256Normalized'], `${path}.sha256Normalized`);
  const size = nonNegativeInteger(object['size'], `${path}.size`);
  const mode = enumValue(object['mode'], ['100644', '100755'], `${path}.mode`);
  const trust = enumValue(object['trust'], TRUST_LEVELS, `${path}.trust`);
  const reviewedBy =
    object['reviewedBy'] === undefined
      ? undefined
      : nonEmptyString(object['reviewedBy'], `${path}.reviewedBy`, 256);
  const reviewedAt =
    object['reviewedAt'] === undefined
      ? undefined
      : nonEmptyString(object['reviewedAt'], `${path}.reviewedAt`, 32);
  if (reviewedAt !== undefined && !isIsoTimestamp(reviewedAt)) {
    invalid(`${path}.reviewedAt`, 'must be an ISO 8601 UTC timestamp');
  }
  const signature = parseSignature(object['signature'], `${path}.signature`);

  return {
    path: artifactPath,
    kind,
    provider,
    sha256,
    sha256Normalized,
    size,
    mode,
    trust,
    ...(reviewedBy !== undefined ? { reviewedBy } : {}),
    ...(reviewedAt !== undefined ? { reviewedAt } : {}),
    signature,
  };
}

function parsePack(value: unknown, path: string): Lockfile['packs'][number] {
  const object = record(value, path);
  exactKeys(object, ['name', 'sha256', 'attestation'], path);
  const name = nonEmptyString(object['name'], `${path}.name`, 256);
  const sha256 = hash(object['sha256'], `${path}.sha256`);
  const attestation =
    object['attestation'] === undefined
      ? undefined
      : nonEmptyString(object['attestation'], `${path}.attestation`, 4096);
  return { name, sha256, ...(attestation !== undefined ? { attestation } : {}) };
}

function parseSignature(value: unknown, path: string): Lockfile['entries'][number]['signature'] {
  if (value === null) return null;
  const object = record(value, path);
  exactKeys(object, ['type', 'value'], path);
  return {
    type: enumValue(object['type'], SIGNATURE_TYPES, `${path}.type`),
    value: nonEmptyString(object['value'], `${path}.value`, 16 * 1024),
  };
}

function parseProvider(value: unknown, path: string): Lockfile['entries'][number]['provider'] {
  const provider = nonEmptyString(value, path, 32);
  if (
    ![
      'claude-code',
      'cursor',
      'codex',
      'gemini',
      'copilot',
      'windsurf',
      'continue',
      'roo',
      'amazon-q',
      'antigravity',
      'shared',
      'unknown',
    ].includes(provider)
  ) {
    invalid(path, 'unknown provider');
  }
  return provider as Lockfile['entries'][number]['provider'];
}

function record(value: unknown, path: string): Record<string, unknown> {
  if (typeof value !== 'object' || value === null || Array.isArray(value)) {
    invalid(path, 'must be an object');
  }
  return value as Record<string, unknown>;
}

function exactKeys(object: Record<string, unknown>, allowed: readonly string[], path: string): void {
  for (const key of Object.keys(object)) {
    if (!allowed.includes(key)) invalid(`${path}.${key}`, 'unknown field');
  }
}

function array(value: unknown, path: string, maxLength: number): readonly unknown[] {
  if (!Array.isArray(value)) invalid(path, 'must be an array');
  if (value.length > maxLength) invalid(path, `exceeds ${maxLength} items`);
  return value;
}

function nonEmptyString(value: unknown, path: string, maxLength: number): string {
  if (typeof value !== 'string' || value.length === 0 || value.length > maxLength) {
    invalid(path, `must be a non-empty string of at most ${maxLength} characters`);
  }
  return value;
}

function hash(value: unknown, path: string): string {
  const result = nonEmptyString(value, path, 64);
  if (!HASH.test(result)) invalid(path, 'must be a lowercase SHA-256 digest');
  return result;
}

function nonNegativeInteger(value: unknown, path: string): number {
  if (typeof value !== 'number' || !Number.isSafeInteger(value) || value < 0) {
    invalid(path, 'must be a non-negative safe integer');
  }
  return value;
}

function enumValue<const T extends readonly string[]>(value: unknown, values: T, path: string): T[number] {
  if (typeof value !== 'string' || !values.includes(value)) {
    invalid(path, `must be one of: ${values.join(', ')}`);
  }
  return value;
}

function isIsoTimestamp(value: string): boolean {
  if (!/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/.test(value)) return false;
  const date = new Date(value);
  return Number.isFinite(date.getTime()) && date.toISOString() === value;
}

function invalid(path: string, message: string): never {
  throw new UsageError('LOCKFILE_INVALID', `${path}: ${message}`);
}

function isMissing(error: unknown): boolean {
  return typeof error === 'object' && error !== null && 'code' in error && error.code === 'ENOENT';
}
