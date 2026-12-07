import { describe, expect, it } from 'vitest';
import { renderVerifyCiErrorJson, renderVerifyCiJson } from '../src/ci.js';

describe('renderVerifyCiJson', () => {
  it('renders a stable machine-readable verification result', () => {
    const output = renderVerifyCiJson({
      path: 'agent-lock.json',
      ok: false,
      entriesChecked: 2,
      packsChecked: 1,
      changes: [
        { type: 'added', path: 'CLAUDE.md', after: 'sha-added' },
        { type: 'pack-untrusted', name: 'vendor/example' },
      ],
    });

    expect(JSON.parse(output)).toEqual({
      schemaVersion: 1,
      lockfile: 'agent-lock.json',
      ok: false,
      entriesChecked: 2,
      packsChecked: 1,
      changes: [
        { type: 'added', path: 'CLAUDE.md', after: 'sha-added' },
        { type: 'pack-untrusted', name: 'vendor/example' },
      ],
    });
  });

  it('serializes a clean result as a successful CI payload', () => {
    expect(JSON.parse(renderVerifyCiJson({
      path: 'agent-lock.json',
      ok: true,
      entriesChecked: 0,
      packsChecked: 0,
      changes: [],
    }))).toEqual({
      schemaVersion: 1,
      lockfile: 'agent-lock.json',
      ok: true,
      entriesChecked: 0,
      packsChecked: 0,
      changes: [],
    });
  });

  it('renders usage and environment failures as a stable CI error payload', () => {
    expect(JSON.parse(renderVerifyCiErrorJson({
      code: 'LOCKFILE_INVALID',
      message: 'invalid lockfile',
      exitCode: 2,
    }))).toEqual({
      schemaVersion: 1,
      ok: false,
      error: {
        code: 'LOCKFILE_INVALID',
        message: 'invalid lockfile',
        exitCode: 2,
      },
    });
  });
});
