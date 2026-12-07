import { DEFAULT_CONFIG, UsageError } from '@agentseal/core';
import { describe, expect, it } from 'vitest';
import { parseArgs, resolveScanOptions } from '../src/args.js';

describe('CLI arguments and configuration', () => {
  it('parses the lock command with an optional root', () => {
    const parsed = parseArgs(['lock', 'fixture']);

    expect(parsed).toEqual({ command: 'lock', root: 'fixture' });
    expect(parseArgs(['lock'])).toEqual({ command: 'lock', root: undefined });
    expect(() => parseArgs(['lock', 'one', 'two'])).toThrow(UsageError);
  });

  it('parses the verify command with an optional root', () => {
    expect(parseArgs(['verify', 'fixture'])).toEqual({
      command: 'verify',
      root: 'fixture',
      trustPolicy: undefined,
      ci: false,
    });
    expect(parseArgs(['verify'])).toEqual({
      command: 'verify',
      root: undefined,
      trustPolicy: undefined,
      ci: false,
    });
    expect(() => parseArgs(['verify', 'one', 'two'])).toThrow(UsageError);
  });

  it('parses the explicit trust policy before or after the optional root', () => {
    expect(parseArgs(['verify', '--trust-policy', 'policy.json', 'fixture'])).toEqual({
      command: 'verify',
      root: 'fixture',
      trustPolicy: 'policy.json',
      ci: false,
    });
    expect(parseArgs(['verify', 'fixture', '--trust-policy', 'policy.json'])).toEqual({
      command: 'verify',
      root: 'fixture',
      trustPolicy: 'policy.json',
      ci: false,
    });
    expect(() => parseArgs(['verify', '--trust-policy'])).toThrow(UsageError);
    expect(() => parseArgs(['verify', '--trust-policy', 'one', '--trust-policy', 'two'])).toThrow(
      UsageError,
    );
  });

  it('parses verify --ci before or after the optional root', () => {
    expect(parseArgs(['verify', '--ci', 'fixture'])).toEqual({
      command: 'verify',
      root: 'fixture',
      trustPolicy: undefined,
      ci: true,
    });
    expect(parseArgs(['verify', 'fixture', '--ci'])).toEqual({
      command: 'verify',
      root: 'fixture',
      trustPolicy: undefined,
      ci: true,
    });
    expect(parseArgs(['verify', '--ci', '--trust-policy', 'policy.json'])).toEqual({
      command: 'verify',
      root: undefined,
      trustPolicy: 'policy.json',
      ci: true,
    });
    expect(() => parseArgs(['verify', '--ci', '--ci'])).toThrow(UsageError);
  });

  it('parses diff with exactly two lockfile paths', () => {
    expect(parseArgs(['diff', 'before.json', 'after.json'])).toEqual({
      command: 'diff',
      before: 'before.json',
      after: 'after.json',
    });
    expect(parseArgs(['diff', '--help'])).toEqual({ command: 'help' });
    expect(() => parseArgs(['diff', 'before.json'])).toThrow(UsageError);
    expect(() => parseArgs(['diff', 'before.json', 'after.json', 'extra'])).toThrow(UsageError);
  });

  it('parses only the hooks install subcommand', () => {
    expect(parseArgs(['hooks', 'install'])).toEqual({
      command: 'hooks',
      action: 'install',
    });
    expect(parseArgs(['hooks', '--help'])).toEqual({ command: 'help' });
    expect(() => parseArgs(['hooks'])).toThrow(UsageError);
    expect(() => parseArgs(['hooks', 'install', 'extra'])).toThrow(UsageError);
  });

  it('requires explicit confirmation before trusting all unsigned entries', () => {
    expect(parseArgs(['trust', 'CLAUDE.md'])).toEqual({
      command: 'trust',
      target: { kind: 'path', path: 'CLAUDE.md' },
    });
    expect(parseArgs(['trust', '--all', '--yes'])).toEqual({
      command: 'trust',
      target: { kind: 'all', confirmed: true },
    });
    expect(parseArgs(['trust', '--yes', '--all'])).toEqual({
      command: 'trust',
      target: { kind: 'all', confirmed: true },
    });
    expect(() => parseArgs(['trust', '--all'])).toThrow(UsageError);
    expect(() => parseArgs(['trust', '--yes'])).toThrow(UsageError);
    expect(() => parseArgs(['trust', 'CLAUDE.md', '--yes'])).toThrow(UsageError);
    expect(() => parseArgs(['trust', '--all', '--yes', 'CLAUDE.md'])).toThrow(UsageError);
  });

  it('parses quiet mode independently from JSON output', () => {
    const parsed = parseArgs(['scan', '--quiet', '--json']);

    expect(parsed.command).toBe('scan');
    if (parsed.command !== 'scan') throw new Error('expected scan arguments');
    expect(parsed.quiet).toBe(true);
    expect(parsed.json).toBe(true);
  });

  it('parses a baseline report and leaves the threshold configurable', () => {
    const parsed = parseArgs(['scan', '--baseline', 'history.json']);

    expect(parsed.command).toBe('scan');
    if (parsed.command !== 'scan') throw new Error('expected scan arguments');
    expect(parsed.baseline).toBe('history.json');
    expect(parsed.failOn).toBeUndefined();
  });

  it('uses config defaults while letting explicit CLI values override them', () => {
    const config = {
      ...DEFAULT_CONFIG,
      failOn: 'low' as const,
      artifacts: {
        include: ['from-config'],
        exclude: ['excluded-by-config'],
        maxFiles: 20,
        maxFileBytes: 2048,
      },
    };
    const parsed = parseArgs([
      'scan',
      '--include',
      'from-cli',
      '--exclude',
      'excluded-by-cli',
      '--max-files',
      '5',
      '--max-file-bytes',
      '512',
      '--fail-on',
      'critical',
      '--json',
    ]);
    if (parsed.command !== 'scan') throw new Error('expected scan arguments');

    expect(resolveScanOptions(parsed, config)).toEqual({
      include: ['from-config', 'from-cli'],
      exclude: ['excluded-by-config', 'excluded-by-cli'],
      maxFiles: 5,
      maxDepth: undefined,
      maxFileBytes: 512,
      failOn: 'critical',
      json: true,
      quiet: false,
    });
  });

  it('uses a configured JSON reporter unless the CLI overrides it', () => {
    const config = { ...DEFAULT_CONFIG, reporters: ['json'] as const };
    const parsed = parseArgs(['scan']);
    if (parsed.command !== 'scan') throw new Error('expected scan arguments');

    expect(resolveScanOptions(parsed, config).json).toBe(true);
  });

  it('rejects configured reporters that the scan command cannot emit', () => {
    const config = { ...DEFAULT_CONFIG, reporters: ['console', 'json'] as const };
    const parsed = parseArgs(['scan']);
    if (parsed.command !== 'scan') throw new Error('expected scan arguments');

    expect(() => resolveScanOptions(parsed, config)).toThrow(UsageError);

    const override = parseArgs(['scan', '--json']);
    if (override.command !== 'scan') throw new Error('expected scan arguments');
    expect(resolveScanOptions(override, config).json).toBe(true);
  });
});
