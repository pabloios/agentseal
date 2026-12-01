import { join } from 'node:path';
import {
  buildLockfile,
  classifyCodePoint,
  createArtifactPathMatcher,
  discover,
  EnvironmentError,
  loadConfig,
  loadLockfile,
  loadPackSignatureFiles,
  readPackBlob,
  readPackBundle,
  resolveRoot,
  sha256Hex,
  UsageError,
  verifyEd25519,
  type LockChange,
  type LockEntry,
  type LockPack,
  type LockVerifyResult,
} from '@agentseal/core';
import { verifySigstoreBlob, type SigstoreBlobInput } from './cosign.js';

const LOCKFILE_NAME = 'agent-lock.json';
const MAX_PREVIEW_LINES = 40;
const MAX_PREVIEW_CHARS = 4096;
const MAX_PREVIEW_LINE_CHARS = 300;

export async function verifyLock(
  rootPath: string,
  trustPolicyPath?: string,
  sigstoreVerifier: (input: SigstoreBlobInput) => Promise<boolean> = verifySigstoreBlob,
): Promise<LockVerifyResult> {
  const root = await resolveRoot(rootPath);
  const config = await loadConfig(root);
  const lockfile = await loadLockfile(join(root, LOCKFILE_NAME));
  const packInputs = await loadPackSignatureFiles(root, lockfile.packs, trustPolicyPath);
  const inventory = await discover({
    root,
    include: config.artifacts.include,
    exclude: [...config.artifacts.exclude, LOCKFILE_NAME],
    maxFiles: config.artifacts.maxFiles,
    maxFileBytes: config.artifacts.maxFileBytes,
  });
  if (inventory.truncated) {
    throw new EnvironmentError(
      'VERIFY_INCOMPLETE',
      'inventory limits were reached; refusing to verify a partial inventory',
    );
  }
  const lockedPaths = new Set(lockfile.entries.map((entry) => entry.path));
  const isArtifactPath = createArtifactPathMatcher({
    include: config.artifacts.include,
    exclude: [...config.artifacts.exclude, LOCKFILE_NAME],
  });
  const incompleteSkip = inventory.skipped.find((skip) => {
    if (skip.reason === 'unreadable' || skip.reason === 'depth') return true;
    if (skip.reason !== 'size') return false;
    return lockedPaths.has(skip.path) || isArtifactPath(skip.path);
  });
  if (incompleteSkip !== undefined) {
    throw new EnvironmentError(
      'VERIFY_INCOMPLETE',
      `cannot inspect ${incompleteSkip.path}; refusing to verify an incomplete inventory`,
    );
  }

  const current = buildLockfile(inventory, {
    tool: lockfile.tool,
    generatedAt: lockfile.generatedAt,
  });
  const lockedByPath = new Map(lockfile.entries.map((entry) => [entry.path, entry]));
  const currentByPath = new Map(current.entries.map((entry) => [entry.path, entry]));
  const changes: LockChange[] = [];

  for (const before of lockfile.entries) {
    const after = currentByPath.get(before.path);
    if (after === undefined) {
      changes.push({ type: 'removed', path: before.path, before: before.sha256 });
    } else if (entryChanged(before, after)) {
      changes.push({
        type: 'modified',
        path: before.path,
        before: before.sha256,
        after: after.sha256,
        diff: currentContentPreview(inventory.texts.get(before.path) ?? null, before, after),
      });
    }
  }

  for (const after of current.entries) {
    if (!lockedByPath.has(after.path)) {
      changes.push({ type: 'added', path: after.path, after: after.sha256 });
    }
  }

  for (const packChange of await verifyPacks(root, lockfile.packs, packInputs, sigstoreVerifier)) {
    changes.push(packChange);
  }

  changes.sort(
    (a, b) => {
      const aIsPack = a.type.startsWith('pack-');
      const bIsPack = b.type.startsWith('pack-');
      if (aIsPack !== bIsPack) return aIsPack ? 1 : -1;
      const aName = 'path' in a ? a.path : a.name;
      const bName = 'path' in b ? b.path : b.name;
      return (
        Buffer.compare(Buffer.from(aName, 'utf8'), Buffer.from(bName, 'utf8')) ||
        a.type.localeCompare(b.type)
      );
    },
  );
  return {
    path: LOCKFILE_NAME,
    ok: changes.length === 0,
    changes,
    entriesChecked: lockfile.entries.length,
    packsChecked: lockfile.packs.length,
  };
}

async function verifyPacks(
  root: string,
  packs: readonly LockPack[],
  inputs: Awaited<ReturnType<typeof loadPackSignatureFiles>>,
  sigstoreVerifier: (input: SigstoreBlobInput) => Promise<boolean>,
): Promise<LockChange[]> {
  if (packs.length === 0) return [];
  const policy = inputs.policy;
  if (policy === undefined) {
    throw new UsageError('PACK_TRUST_POLICY_REQUIRED', 'a trust policy is required for packs');
  }
  const sidecarRecords = new Map((inputs.sidecar?.packs ?? []).map((record) => [record.name, record]));
  const keys = new Map(policy.ed25519Keys.map((key) => [key.id, key]));
  const sigstoreRules = new Map(policy.sigstore.map((rule) => [rule.pack, rule]));
  const changes: LockChange[] = [];

  for (const pack of packs) {
    const record = sidecarRecords.get(pack.name);
    if (record === undefined) {
      changes.push({ type: 'pack-untrusted', name: pack.name });
      continue;
    }

    const blob = await readPackBlob(root, record.path);
    if (blob === undefined) {
      changes.push({ type: 'pack-missing', name: pack.name });
      continue;
    }
    const actualDigest = sha256Hex(blob);
    if (actualDigest !== pack.sha256) {
      changes.push({
        type: 'pack-modified',
        name: pack.name,
        before: pack.sha256,
        after: actualDigest,
      });
      continue;
    }
    if (record.signature === undefined) {
      changes.push({ type: 'pack-untrusted', name: pack.name });
      continue;
    }

    let trusted: boolean;
    if (record.signature.type === 'ed25519') {
      const key = keys.get(record.signature.keyId);
      if (key === undefined) {
        throw new UsageError(
          'PACK_TRUST_POLICY_KEY_MISSING',
          `trust policy does not contain Ed25519 key "${record.signature.keyId}"`,
        );
      }
      trusted = verifyEd25519(blob, record.signature, key);
    } else {
      const rule = sigstoreRules.get(pack.name);
      if (rule === undefined || inputs.sigstoreTrustedRootBytes === undefined) {
        throw new UsageError(
          'PACK_TRUST_POLICY_IDENTITY_MISSING',
          `trust policy does not authorize Sigstore pack "${pack.name}"`,
        );
      }
      const bundle = await readPackBundle(root, record.signature.bundlePath);
      trusted = await sigstoreVerifier({
        blob,
        bundle,
        trustedRoot: inputs.sigstoreTrustedRootBytes,
        certificateIdentity: rule.certificateIdentity,
        oidcIssuer: rule.oidcIssuer,
      });
    }

    if (!trusted) changes.push({ type: 'pack-untrusted', name: pack.name });
  }
  return changes;
}

function entryChanged(before: LockEntry, after: LockEntry): boolean {
  return (
    before.kind !== after.kind ||
    before.provider !== after.provider ||
    before.sha256 !== after.sha256 ||
    before.sha256Normalized !== after.sha256Normalized ||
    before.size !== after.size ||
    before.mode !== after.mode
  );
}

function currentContentPreview(
  text: string | null,
  before: LockEntry,
  after: LockEntry,
): string {
  const output = [
    'Previous content is not stored in the lockfile; current content preview only.',
    `sha256: ${before.sha256} -> ${after.sha256}`,
  ];
  const metadata: string[] = [];
  if (before.kind !== after.kind) metadata.push(`kind: ${before.kind} -> ${after.kind}`);
  if (before.provider !== after.provider) {
    metadata.push(`provider: ${before.provider} -> ${after.provider}`);
  }
  if (before.sha256Normalized !== after.sha256Normalized) {
    metadata.push(`sha256Normalized: ${before.sha256Normalized} -> ${after.sha256Normalized}`);
  }
  if (before.size !== after.size) metadata.push(`size: ${before.size} -> ${after.size}`);
  if (before.mode !== after.mode) metadata.push(`mode: ${before.mode} -> ${after.mode}`);
  output.push(...metadata);

  if (before.sha256 === after.sha256) return output.join('\n');
  if (text === null) {
    output.push('Current content is binary or unavailable.');
    return output.join('\n');
  }

  output.push('Current lines:');
  let charCount = output.join('\n').length;
  const lines = text === '' ? [] : text.split('\n');
  if (lines.at(-1) === '') lines.pop();
  let truncated = false;
  for (let index = 0; index < lines.length; index += 1) {
    if (index >= MAX_PREVIEW_LINES) {
      truncated = true;
      break;
    }
    const line = lines[index];
    if (line === undefined) continue;
    const normalizedLine = line.endsWith('\r') ? line.slice(0, -1) : line;
    const escaped = visualizeInvisibles(normalizedLine);
    const codePoints = Array.from(escaped);
    const clippedLine =
      codePoints.length > MAX_PREVIEW_LINE_CHARS
        ? `${codePoints.slice(0, MAX_PREVIEW_LINE_CHARS).join('')}…`
        : escaped;
    const rendered = `+${index + 1}: ${clippedLine}`;
    if (charCount + rendered.length + 1 > MAX_PREVIEW_CHARS) {
      truncated = true;
      break;
    }
    output.push(rendered);
    charCount += rendered.length + 1;
    if (clippedLine !== escaped) truncated = true;
  }
  if (truncated) output.push('… current content preview truncated');
  return output.join('\n');
}

function visualizeInvisibles(line: string): string {
  let output = '';
  for (const character of line) {
    const codePoint = character.codePointAt(0);
    if (codePoint === undefined) continue;
    if (
      classifyCodePoint(codePoint) !== null ||
      codePoint === 0x09 ||
      codePoint === 0x0d ||
      codePoint === 0x2028 ||
      codePoint === 0x2029
    ) {
      output += `·U+${codePoint.toString(16).toUpperCase().padStart(4, '0')}·`;
    } else {
      output += character;
    }
  }
  return output;
}
