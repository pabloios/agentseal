/** Process exit codes. Part of the public CI contract: never renumber. */
export const EXIT = {
  ok: 0,
  findings: 1,
  usage: 2,
  internal: 3,
} as const;

export type ExitCode = (typeof EXIT)[keyof typeof EXIT];

/**
 * A failure the user can act on (bad root, bad config).
 * Distinct from an environment failure (no container, engine crash).
 */
export class UsageError extends Error {
  readonly code: string;
  readonly exitCode: ExitCode;
  readonly detail: Readonly<Record<string, unknown>> | undefined;

  constructor(code: string, message: string, detail?: Readonly<Record<string, unknown>>) {
    super(message);
    this.name = 'UsageError';
    this.code = code;
    this.exitCode = EXIT.usage;
    this.detail = detail;
  }
}

/** A failure of the environment or of AgentSeal itself. */
export class EnvironmentError extends Error {
  readonly code: string;
  readonly exitCode: ExitCode;
  readonly detail: Readonly<Record<string, unknown>> | undefined;

  constructor(code: string, message: string, detail?: Readonly<Record<string, unknown>>) {
    super(message);
    this.name = 'EnvironmentError';
    this.code = code;
    this.exitCode = EXIT.internal;
    this.detail = detail;
  }
}

export function describeError(error: unknown): string {
  if (error instanceof UsageError || error instanceof EnvironmentError) {
    return `[${error.code}] ${error.message}`;
  }
  if (error instanceof Error) {
    return error.message;
  }
  return String(error);
}

export function exitCodeFor(error: unknown): ExitCode {
  if (error instanceof UsageError || error instanceof EnvironmentError) {
    return error.exitCode;
  }
  return EXIT.internal;
}
