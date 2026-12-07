import type { LockVerifyResult } from '@agentseal/core';

export interface VerifyCiError {
  readonly code: string;
  readonly message: string;
  readonly exitCode: 2 | 3;
}

export function renderVerifyCiJson(result: LockVerifyResult): string {
  return `${JSON.stringify(
    {
      schemaVersion: 1,
      lockfile: result.path,
      ok: result.ok,
      entriesChecked: result.entriesChecked,
      packsChecked: result.packsChecked,
      changes: result.changes,
    },
    null,
    2,
  )}\n`;
}

export function renderVerifyCiErrorJson(error: VerifyCiError): string {
  return `${JSON.stringify(
    {
      schemaVersion: 1,
      ok: false,
      error,
    },
    null,
    2,
  )}\n`;
}
