import { access, realpath, stat } from 'node:fs/promises';
import { join, parse, resolve } from 'node:path';
import picomatch from 'picomatch';
import { UsageError } from '../errors.js';
import { normalizeForDigest, sha256Hex, sha256Text } from '../digest/sha256.js';
import { readCapped } from '../io/read.js';
import { decode } from '../text/encoding.js';
import { classifyUnicode } from '../text/unicode.js';
import type {
  Artifact,
  InventoryNote,
  InventoryResult,
  InventorySkip,
  ProviderId,
  UnicodeReport,
} from '../types.js';
import { PROVIDERS, specsFor, type SurfaceSpec } from './manifests.js';
import { walk } from './walk.js';

const MiB = 1024 * 1024;

const GLOB_OPTIONS = { noext: true, dot: true } as const;

export interface DiscoverOptions {
  readonly root: string;
  /** Extra globs, added with the lowest precedence. */
  readonly include?: readonly string[];
  /** Globs removed after matching. `.gitignore` is deliberately not consulted. */
  readonly exclude?: readonly string[];
  readonly providers?: readonly ProviderId[];
  readonly maxFiles?: number;
  readonly maxFileBytes?: number;
  readonly maxTotalBytes?: number;
  readonly maxDepth?: number;
  readonly timeBudgetMs?: number;
  readonly maxUnicodeRuns?: number;
}

export interface UnicodeFact {
  readonly path: string;
  readonly report: UnicodeReport;
}

interface CompiledSpec extends SurfaceSpec {
  readonly matches: (path: string) => boolean;
}

/**
 * Resolve and validate the scan root.
 *
 * Refuses filesystem roots: "scan /" is never what the user meant, and it is
 * the fastest way to make a CLI unusable in CI.
 */
export async function resolveRoot(input: string): Promise<string> {
  if (input.trim() === '') {
    throw new UsageError('INVALID_ROOT', 'root path is empty');
  }
  if (input.includes('\0')) {
    throw new UsageError('INVALID_ROOT', 'root path contains a NUL byte');
  }
  if (input.startsWith('\\\\') || input.startsWith('//')) {
    throw new UsageError('INVALID_ROOT', 'UNC and network paths are not supported', { root: input });
  }

  const absolute = resolve(input);
  if (parse(absolute).root === absolute) {
    throw new UsageError('INVALID_ROOT', 'refusing to scan a filesystem root', {
      root: absolute,
    });
  }

  let real: string;
  try {
    real = await realpath(absolute);
  } catch {
    throw new UsageError('INVALID_ROOT', 'root does not exist', { root: absolute });
  }

  const stats = await stat(real);
  if (!stats.isDirectory()) {
    throw new UsageError('INVALID_ROOT', 'root is not a directory', { root: absolute });
  }
  return real;
}

/** Providers whose markers exist. A hint, never a filter. */
export async function detectProviders(root: string): Promise<ProviderId[]> {
  const found: ProviderId[] = [];
  for (const provider of PROVIDERS) {
    for (const marker of provider.markers) {
      try {
        await access(join(root, marker));
        found.push(provider.id);
        break;
      } catch {
        // marker absent
      }
    }
  }
  return found;
}

export async function discover(options: DiscoverOptions): Promise<InventoryResult> {
  const root = await resolveRoot(options.root);
  const specs = buildSpecs(options);
  const exclude = (options.exclude ?? []).map((glob) => picomatch(glob, GLOB_OPTIONS));
  const maxFileBytes = options.maxFileBytes ?? MiB;
  const maxUnicodeRuns = options.maxUnicodeRuns ?? 1000;

  const walked = await walk(root, {
    ...(options.maxFiles !== undefined ? { maxFiles: options.maxFiles } : {}),
    ...(options.maxTotalBytes !== undefined ? { maxTotalBytes: options.maxTotalBytes } : {}),
    ...(options.maxDepth !== undefined ? { maxDepth: options.maxDepth } : {}),
    ...(options.timeBudgetMs !== undefined ? { timeBudgetMs: options.timeBudgetMs } : {}),
    maxFileBytes,
  });

  const artifacts: Artifact[] = [];
  const unicode: UnicodeFact[] = [];
  const notes: InventoryNote[] = [];
  const skipped: InventorySkip[] = [...walked.skipped];
  const absolutePaths = new Map<string, string>();
  const texts = new Map<string, string | null>();

  for (const file of walked.files) {
    if (exclude.some((isExcluded) => isExcluded(file.relPath))) {
      skipped.push({ path: file.relPath, reason: 'excluded' });
      continue;
    }

    const matches = specs.filter((spec) => spec.matches(file.relPath));
    if (matches.length === 0) continue;

    const best = pickBest(matches);
    const read = await readCapped(file.absPath, maxFileBytes);
    if (!read.ok) {
      skipped.push({
        path: file.relPath,
        reason: read.reason === 'symlink' ? 'symlink-escape' : read.reason,
      });
      continue;
    }

    const bytes = read.bytes;
    const decoded = decode(bytes);
    const rawDigest = sha256Hex(bytes);
    const normalizedDigest =
      decoded.text === null ? rawDigest : sha256Text(normalizeForDigest(decoded.text));

    artifacts.push({
      path: file.relPath,
      kind: best.kind,
      provider: best.provider,
      digest: { algorithm: 'sha256', value: rawDigest },
      digestNormalized: { algorithm: 'sha256', value: normalizedDigest },
      size: bytes.length,
      mode: file.mode,
      encoding: decoded.encoding,
      lineEndings: decoded.lineEndings,
      bom: decoded.bom,
      symlink: null,
    });
    absolutePaths.set(file.relPath, file.absPath);
    texts.set(file.relPath, decoded.text);
    if (decoded.text !== null) {
      const classification = classifyUnicode(decoded.text, { maxRuns: maxUnicodeRuns });
      unicode.push({
        path: file.relPath,
        report: {
          sha256: rawDigest,
          encoding: decoded.encoding,
          bom: decoded.bom,
          lineEndings: decoded.lineEndings,
          counts: classification.counts,
          runs: classification.runs,
          truncated: classification.truncated,
        },
      });
    }

    const distinct = new Map<string, { kind: Artifact['kind']; surface: SurfaceSpec['surface'] }>();
    for (const match of matches) {
      distinct.set(`${match.kind}/${match.surface}`, { kind: match.kind, surface: match.surface });
    }
    if (distinct.size > 1) {
      notes.push({
        path: file.relPath,
        note: 'multi-match',
        kinds: unique([...distinct.values()].map((v) => v.kind)),
        surfaces: unique([...distinct.values()].map((v) => v.surface)),
      });
    }
  }

  artifacts.sort((a, b) => Buffer.compare(Buffer.from(a.path, 'utf8'), Buffer.from(b.path, 'utf8')));
  unicode.sort((a, b) => Buffer.compare(Buffer.from(a.path, 'utf8'), Buffer.from(b.path, 'utf8')));
  notes.sort((a, b) => Buffer.compare(Buffer.from(a.path, 'utf8'), Buffer.from(b.path, 'utf8')));
  skipped.sort(
    (a, b) =>
      Buffer.compare(Buffer.from(a.path, 'utf8'), Buffer.from(b.path, 'utf8')) ||
      a.reason.localeCompare(b.reason),
  );

  return {
    root,
    artifacts,
    skipped,
    notes,
    unicode,
    absolutePaths,
    texts,
    truncated: walked.truncated,
  };
}

export function createArtifactPathMatcher(
  options: Pick<DiscoverOptions, 'include' | 'exclude' | 'providers'> = {},
): (path: string) => boolean {
  const specs = buildSpecs(options);
  const excludes = (options.exclude ?? []).map((glob) => picomatch(glob, GLOB_OPTIONS));
  return (path) =>
    !excludes.some((isExcluded) => isExcluded(path)) && specs.some((spec) => spec.matches(path));
}

function buildSpecs(
  options: Pick<DiscoverOptions, 'include' | 'providers'>,
): readonly CompiledSpec[] {
  const fromManifests = specsFor(options.providers);
  const fromInclude: SurfaceSpec[] = (options.include ?? []).map((glob) => ({
    glob,
    kind: 'unknown',
    surface: 'context',
    layer: 'unknown',
    precedence: 1,
    parse: 'none',
    provider: 'unknown',
  }));

  return [...fromManifests, ...fromInclude].map((spec) => ({
    ...spec,
    matches: picomatch(spec.glob, GLOB_OPTIONS),
  }));
}

/** Highest precedence wins; ties are broken by glob (byte order) for determinism. */
function pickBest(matches: readonly CompiledSpec[]): CompiledSpec {
  const sorted = [...matches].sort(
    (a, b) => b.precedence - a.precedence || a.glob.localeCompare(b.glob),
  );
  const first = sorted[0];
  if (first === undefined) {
    throw new Error('pickBest called with no matches');
  }
  return first;
}

function unique<T>(values: readonly T[]): T[] {
  return [...new Set(values)];
}

export { isInside } from './walk.js';
