import { buildFinding, type Artifact, type Finding, type RegistryName, type Rule } from '@lockagent/core';

export interface PackageMention {
  readonly registry: RegistryName;
  readonly name: string;
  readonly line: number;
}

const COMMANDS: readonly (readonly [RegistryName, RegExp])[] = [
  ['npm', /\b(?:npm\s+(?:i|install|add)|pnpm\s+(?:add|dlx)|yarn\s+add|npx)\s+([^\n`|;&<>()]+)/g],
  ['pypi', /\b(?:pip3?\s+install|uv\s+add|uvx|pipx\s+(?:install|run))\s+([^\n`|;&<>()]+)/g],
  ['crates', /\bcargo\s+(?:add|install)\s+([^\n`|;&<>()]+)/g],
];

// Anything else (paths, URLs, placeholders, prose) is not looked up.
const NAMES: Readonly<Record<RegistryName, RegExp>> = {
  npm: /^(@[a-z0-9][a-z0-9._-]*\/)?[a-z0-9][a-z0-9._-]{1,100}$/,
  pypi: /^[A-Za-z0-9][A-Za-z0-9._-]{1,100}$/,
  crates: /^[A-Za-z][A-Za-z0-9_-]{1,63}$/,
};
const RUNNERS = /\b(npx|dlx|uvx|pipx\s+run)\b/;

/** Package names that the text tells a reader to install. */
export function extractPackages(text: string): PackageMention[] {
  const mentions: PackageMention[] = [];
  text.split('\n').forEach((content, index) => {
    for (const [registry, pattern] of COMMANDS) {
      for (const match of content.matchAll(pattern)) {
        for (const token of (match[1] ?? '').trim().split(/\s+/)) {
          if (token.startsWith('-')) continue;
          // Drop a version suffix, keeping the leading @ of a scope.
          const name = token.replace(/(?!^)(@|==|>=|<=|~=|\[).*$/, '').replace(/[.,:'"]+$/, '');
          if (!NAMES[registry].test(name)) break;
          mentions.push({ registry, name, line: index + 1 });
          // `npx tool serve`: what follows the tool is its arguments.
          if (RUNNERS.test(match[0])) break;
        }
      }
    }
  });
  return mentions;
}

// MCP clients start a server from `command` + `args`; a runner such as `npx`
// downloads the package named in the first non-flag argument.
const MCP_RUNNERS: Readonly<Record<string, RegistryName>> = { npx: 'npm', bunx: 'npm', uvx: 'pypi' };
const RUNNER_FLAGS_WITH_VALUE = new Set(['-p', '--package', '--from', '--with', '--python']);

/** Packages that the MCP servers in a client config download when they start. */
export function extractMcpPackages(text: string): PackageMention[] {
  let config: unknown;
  try {
    config = JSON.parse(text);
  } catch {
    return [];
  }
  const lines = text.split('\n');
  const mentions: PackageMention[] = [];
  for (const server of mcpServers(config)) {
    const command = typeof server['command'] === 'string' ? basename(server['command']) : '';
    const args = Array.isArray(server['args'])
      ? server['args'].filter((a): a is string => typeof a === 'string')
      : [];
    let registry = MCP_RUNNERS[command];
    let rest = args;
    if (registry === undefined && command.startsWith('pnpm') && args[0] === 'dlx') {
      registry = 'npm';
      rest = args.slice(1);
    } else if (registry === undefined && command === 'pipx' && args[0] === 'run') {
      registry = 'pypi';
      rest = args.slice(1);
    }
    if (registry === undefined) continue;
    const token = firstPackageArgument(rest);
    if (token === undefined) continue;
    const name = token.replace(/(?!^)(@|==|>=|<=|~=|\[).*$/, '');
    if (!NAMES[registry].test(name)) continue;
    const index = lines.findIndex((line) => line.includes(JSON.stringify(token)));
    mentions.push({ registry, name, line: index === -1 ? 1 : index + 1 });
  }
  return mentions;
}

function mcpServers(config: unknown): Record<string, unknown>[] {
  if (!isRecord(config)) return [];
  // Claude Code / Cursor use `mcpServers`, VS Code uses `servers`, others nest under `mcp`.
  const containers = [config['mcpServers'], config['servers'], isRecord(config['mcp']) ? config['mcp']['servers'] : undefined];
  const servers: Record<string, unknown>[] = [];
  for (const container of containers) {
    const values = Array.isArray(container) ? container : isRecord(container) ? Object.values(container) : [];
    for (const value of values) if (isRecord(value)) servers.push(value);
  }
  return servers;
}

function firstPackageArgument(args: readonly string[]): string | undefined {
  for (let i = 0; i < args.length; i += 1) {
    const arg = args[i] ?? '';
    if (RUNNER_FLAGS_WITH_VALUE.has(arg)) return args[i + 1];
    if (arg.startsWith('--package=')) return arg.slice('--package='.length);
    if (arg.startsWith('-')) continue;
    return arg;
  }
  return undefined;
}

function basename(command: string): string {
  return command.split(/[\\/]/).pop()?.replace(/\.(cmd|exe)$/i, '') ?? command;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

const URLS: Readonly<Record<RegistryName, (name: string) => string>> = {
  npm: (name) => `https://registry.npmjs.org/${name.replace('/', '%2F')}`,
  pypi: (name) => `https://pypi.org/pypi/${name}/json`,
  crates: (name) => `https://crates.io/api/v1/crates/${name}`,
};

export type PackageStatus = 'exists' | 'missing' | 'unknown';

export interface PackageLookup {
  readonly status: PackageStatus;
  /** When the package was first published, if the registry says. */
  readonly createdAt?: string;
}

// A popular npm package's full document can run to many megabytes; past this
// we still know it exists, just not its age.
const MAX_METADATA_BYTES = 8 * 1024 * 1024;

export async function lookupPackage(
  registry: RegistryName,
  name: string,
  request: typeof fetch = fetch,
): Promise<PackageLookup> {
  try {
    const response = await request(URLS[registry](name), {
      headers: { 'user-agent': 'lockagent', accept: 'application/json' },
      redirect: 'error',
      signal: AbortSignal.timeout(10_000),
    });
    if (response.status === 404) {
      await response.body?.cancel();
      return { status: 'missing' };
    }
    if (!response.ok) {
      await response.body?.cancel();
      return { status: 'unknown' };
    }
    const createdAt = createdDate(registry, await readJson(response));
    return createdAt === undefined ? { status: 'exists' } : { status: 'exists', createdAt };
  } catch {
    // Offline is "unknown", never "safe".
    return { status: 'unknown' };
  }
}

async function readJson(response: Response): Promise<unknown> {
  const length = Number(response.headers.get('content-length') ?? '0');
  if (length > MAX_METADATA_BYTES) {
    await response.body?.cancel();
    return null;
  }
  const text = await response.text();
  if (text.length > MAX_METADATA_BYTES) return null;
  try {
    return JSON.parse(text) as unknown;
  } catch {
    return null;
  }
}

function createdDate(registry: RegistryName, body: unknown): string | undefined {
  if (!isRecord(body)) return undefined;
  let value: unknown;
  if (registry === 'npm') {
    value = isRecord(body['time']) ? body['time']['created'] : undefined;
  } else if (registry === 'crates') {
    value = isRecord(body['crate']) ? body['crate']['created_at'] : undefined;
  } else if (isRecord(body['releases'])) {
    // PyPI has no creation date: take the oldest upload of any release.
    const uploads = Object.values(body['releases'])
      .flatMap((files) => (Array.isArray(files) ? files : []))
      .map((file) => (isRecord(file) ? file['upload_time_iso_8601'] : undefined))
      .filter((time): time is string => typeof time === 'string')
      .sort();
    value = uploads[0];
  }
  return typeof value === 'string' && !Number.isNaN(Date.parse(value)) ? value : undefined;
}

/** Days a package must have been public before it stops counting as new. */
export const NEW_PACKAGE_DAYS = 30;

export function isNewPackage(lookup: PackageLookup, now: Date = new Date()): boolean {
  if (lookup.createdAt === undefined) return false;
  const age = now.getTime() - Date.parse(lookup.createdAt);
  return age >= 0 && age < NEW_PACKAGE_DAYS * 24 * 60 * 60 * 1000;
}

const MISSING_PACKAGE: Rule = {
  id: 'AS-PKG-001',
  version: 1,
  title: 'Instrucciones que instalan un paquete que no existe',
  severity: 'high',
  confidence: 'medium',
  surface: 'package',
  requires: ['registry'],
  match: { registry: { status: ['missing'] } },
  remediation:
    'Comprueba el nombre. Un paquete inexistente puede registrarlo un atacante en cualquier momento. Un paquete privado también aparece como inexistente.',
  mappings: ['OWASP-LLM-09'],
};

export function missingPackageFinding(
  artifact: Artifact,
  mention: PackageMention,
): Finding {
  return buildFinding(
    MISSING_PACKAGE,
    artifact,
    [
      { type: 'text', line: mention.line, column: 1, excerpt: `${mention.registry}: ${mention.name}` },
    ],
    'provenance',
  );
}

const NEW_PACKAGE: Rule = {
  id: 'AS-PKG-002',
  version: 1,
  title: 'Instrucciones o servidor MCP que usan un paquete publicado hace menos de 30 días',
  severity: 'medium',
  confidence: 'low',
  surface: 'package',
  requires: ['registry'],
  match: { registry: { status: ['exists'] } },
  remediation:
    'Revisa quién publica el paquete y fija una versión exacta. Un paquete muy nuevo con un nombre parecido a uno conocido es el patrón típico de typosquatting.',
  mappings: ['OWASP-LLM-03'],
};

export function newPackageFinding(
  artifact: Artifact,
  mention: PackageMention,
  createdAt: string,
): Finding {
  return buildFinding(
    NEW_PACKAGE,
    artifact,
    [
      {
        type: 'text',
        line: mention.line,
        column: 1,
        excerpt: `${mention.registry}: ${mention.name} (first published ${createdAt.slice(0, 10)})`,
      },
    ],
    'provenance',
  );
}
