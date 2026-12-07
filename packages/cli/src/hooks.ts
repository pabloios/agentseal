import {
  chmod,
  lstat,
  mkdir,
  mkdtemp,
  readFile,
  rename,
  rm,
  writeFile,
} from 'node:fs/promises';
import { execFileSync } from 'node:child_process';
import { basename, dirname, isAbsolute, join, resolve } from 'node:path';

const HOOK_NAME = 'post-checkout';
const START_MARKER = '# >>> agentseal managed post-checkout >>>';
const END_MARKER = '# <<< agentseal managed post-checkout <<<';

export interface HookInstallResult {
  readonly path: string;
  readonly changed: boolean;
}

export async function installPostCheckoutHook(
  rootPath: string,
  nodeExecutable: string,
  cliEntry: string,
): Promise<HookInstallResult> {
  const repositoryRoot = execFileSync('git', ['rev-parse', '--show-toplevel'], {
    cwd: rootPath,
    encoding: 'utf8',
  }).trim();
  const configuredPath = execFileSync('git', ['rev-parse', '--git-path', `hooks/${HOOK_NAME}`], {
    cwd: repositoryRoot,
    encoding: 'utf8',
  }).trim();
  const hookPath = isAbsolute(configuredPath)
    ? resolve(configuredPath)
    : resolve(repositoryRoot, configuredPath);

  await mkdir(dirname(hookPath), { recursive: true });

  const existing = await readExistingHook(hookPath);
  const eol = existing?.content.includes('\r\n') === true ? '\r\n' : '\n';
  const block = createManagedBlock(nodeExecutable, cliEntry, eol);

  if (
    existing !== undefined &&
    (existing.content.includes(START_MARKER) || existing.content.includes(END_MARKER))
  ) {
    const updated = replaceManagedBlock(existing.content, block);
    const mode = executableMode(existing.mode);
    if (updated === existing.content && mode === existing.mode) {
      return { path: hookPath, changed: false };
    }
    await replaceHook(hookPath, updated, mode);
    return { path: hookPath, changed: true };
  }

  const content = existing?.content ?? '#!/bin/sh\n';
  const updated = insertManagedBlock(content, block, eol);
  await replaceHook(
    hookPath,
    updated,
    existing === undefined ? 0o755 : executableMode(existing.mode),
  );
  return { path: hookPath, changed: true };
}

async function readExistingHook(
  hookPath: string,
): Promise<{ readonly content: string; readonly mode: number } | undefined> {
  let stat;
  try {
    stat = await lstat(hookPath);
  } catch (error) {
    if (isMissingPath(error)) return undefined;
    throw error;
  }

  if (stat.isSymbolicLink()) {
    throw new Error(`refusing to modify post-checkout hook symlink: ${hookPath}`);
  }
  if (!stat.isFile()) {
    throw new Error(`refusing to modify non-file post-checkout hook: ${hookPath}`);
  }

  const bytes = await readFile(hookPath);
  const content = bytes.toString('utf8');
  if (!Buffer.from(content, 'utf8').equals(bytes)) {
    throw new Error(`refusing to modify non-UTF-8 post-checkout hook: ${hookPath}`);
  }
  const firstLine = content.split(/\r?\n/, 1)[0] ?? '';
  if (!isShellShebang(firstLine)) {
    throw new Error(
      `refusing to modify post-checkout hook without a supported shell shebang: ${hookPath}`,
    );
  }
  return { content, mode: stat.mode & 0o777 };
}

function isShellShebang(line: string): boolean {
  if (!line.startsWith('#!')) return false;
  const parts = line.slice(2).trim().split(/\s+/);
  const interpreter = basename(parts[0] ?? '');
  if (interpreter === 'sh' || interpreter === 'bash') return true;
  return (
    interpreter === 'env' &&
    (parts[1] === 'sh' ||
      parts[1] === 'bash' ||
      (parts[1] === '-S' && (parts[2] === 'sh' || parts[2] === 'bash')))
  );
}

function executableMode(mode: number): number {
  return process.platform === 'win32' ? mode : mode | 0o100;
}

function createManagedBlock(nodeExecutable: string, cliEntry: string, eol: string): string {
  const command = `${shellQuote(nodeExecutable)} ${shellQuote(resolve(cliEntry))} verify .`;
  return [
    START_MARKER,
    'if [ "$3" = "1" ] && [ -f agent-lock.json ]; then',
    `  if ! ${command} >/dev/null 2>&1; then`,
    "    printf '%s\\n' 'AgentSeal: verification failed; checkout completed without blocking.' >&2",
    "    printf '%s\\n' 'Run agentseal verify --trust-policy <path> if packs need an explicit trust policy.' >&2",
    '  fi',
    'fi',
    END_MARKER,
  ].join(eol);
}

function shellQuote(value: string): string {
  const normalized = process.platform === 'win32' ? value.replaceAll('\\', '/') : value;
  return `'${normalized.replaceAll("'", `'"'"'`)}'`;
}

function insertManagedBlock(content: string, block: string, eol: string): string {
  const newlineIndex = content.indexOf('\n');
  if (newlineIndex === -1) return `${content}${eol}${block}${eol}`;
  const insertionPoint = newlineIndex + 1;
  return `${content.slice(0, insertionPoint)}${block}${eol}${content.slice(insertionPoint)}`;
}

function replaceManagedBlock(content: string, block: string): string {
  const start = content.indexOf(START_MARKER);
  const end = content.indexOf(END_MARKER, start + START_MARKER.length);
  if (
    start < 0 ||
    end < 0 ||
    content.indexOf(START_MARKER, start + START_MARKER.length) >= 0 ||
    content.indexOf(END_MARKER, end + END_MARKER.length) >= 0
  ) {
    throw new Error('existing AgentSeal post-checkout hook block is malformed');
  }
  return `${content.slice(0, start)}${block}${content.slice(end + END_MARKER.length)}`;
}

async function replaceHook(hookPath: string, content: string, mode: number): Promise<void> {
  const stagingDirectory = await mkdtemp(join(dirname(hookPath), '.agentseal-hook-'));
  try {
    const stagedHook = join(stagingDirectory, HOOK_NAME);
    await writeFile(stagedHook, content, { encoding: 'utf8', mode });
    await chmod(stagedHook, mode);
    await rename(stagedHook, hookPath);
  } finally {
    await rm(stagingDirectory, { recursive: true, force: true });
  }
}

function isMissingPath(error: unknown): boolean {
  return (
    typeof error === 'object' &&
    error !== null &&
    'code' in error &&
    error.code === 'ENOENT'
  );
}
