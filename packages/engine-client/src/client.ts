import { spawn, type ChildProcessWithoutNullStreams } from 'node:child_process';
import { randomUUID } from 'node:crypto';
import { isAbsolute } from 'node:path';
import { TextDecoder } from 'node:util';

const PROTOCOL_VERSION = 1;
const MAX_LINE_BYTES = 8 * 1024 * 1024;
const MAX_STDERR_BYTES = 64 * 1024;
const MAX_DEADLINE_MS = 300_000;
const HANDSHAKE_TIMEOUT_MS = 5_000;
const SHUTDOWN_TIMEOUT_MS = 5_000;
const MAX_SHUTDOWN_WAIT_MS = 2_000;

export interface EngineLaunchConfig {
  readonly executable: string;
  readonly args: readonly string[];
  readonly cwd: string;
  readonly env: Readonly<Record<string, string>>;
}

export interface EngineInfo {
  readonly protocolVersion: 1;
  readonly engineVersion: string;
  readonly pythonVersion: string;
  readonly platform: string;
  readonly limits: {
    readonly maxLineBytes: number;
    readonly maxSessionBytes: number;
    readonly maxConcurrency: number;
    readonly maxQueue: number;
    readonly maxDeadlineMs: number;
  };
  readonly capabilities: {
    readonly unicode: boolean;
    readonly ast: readonly string[];
    readonly snapshot: boolean;
    readonly sandbox: {
      readonly available: boolean;
      readonly runtime: 'docker' | 'podman' | null;
      readonly runtimeVersion: string | null;
      readonly imageDigest: string | null;
    };
    readonly trace: boolean;
    readonly mcpProbe: boolean;
    readonly redact: boolean;
  };
}

export interface SnapshotCreateInput {
  readonly root: string;
  readonly maxBytes?: number;
  readonly maxFiles?: number;
}

export interface SnapshotArtifact {
  readonly tarPath: string;
  readonly sha256: string;
  readonly fileCount: number;
  readonly bytes: number;
}

export interface SandboxRunInput {
  readonly command: readonly string[];
  readonly timeoutMs?: number;
}

export interface SandboxRunResult {
  readonly exitCode: number;
  readonly timedOut: boolean;
}

export class EngineClientError extends Error {
  constructor(
    readonly code: string,
    message: string,
  ) {
    super(message);
    this.name = 'EngineClientError';
  }
}

interface PendingRequest {
  readonly resolve: (result: unknown) => void;
  readonly reject: (error: EngineClientError) => void;
  readonly timer: NodeJS.Timeout;
}

export class EngineClient {
  private readonly child: ChildProcessWithoutNullStreams;
  private readonly pending = new Map<string, PendingRequest>();
  private stdoutBuffer = Buffer.alloc(0);
  private stderrTail = Buffer.alloc(0);
  private failure: EngineClientError | undefined;
  private engineInfo: EngineInfo | undefined;
  private closing = false;
  private closed = false;
  private readonly exitPromise: Promise<number | null>;

  private constructor(config: EngineLaunchConfig) {
    validateLaunchConfig(config);
    this.child = spawn(config.executable, [...config.args], {
      cwd: config.cwd,
      env: { ...config.env },
      shell: false,
      stdio: ['pipe', 'pipe', 'pipe'],
      windowsHide: true,
    });
    this.exitPromise = new Promise((resolve) => {
      this.child.once('close', (code) => resolve(code));
    });
    this.child.stdout.on('data', (chunk: Buffer) => this.handleOutput(chunk));
    this.child.stderr.on('data', (chunk: Buffer) => this.captureStderr(chunk));
    this.child.once('error', () => {
      this.fail(new EngineClientError('ENGINE_MISSING', 'could not start the engine process'));
    });
    this.child.once('close', (code) => {
      this.closed = true;
      if (!this.closing || this.pending.size > 0) {
        this.fail(
          new EngineClientError(
            'ENGINE_CRASH',
            this.withStderr(
              `engine process exited before shutdown${code === null ? '' : ` (${code})`}`,
            ),
          ),
        );
      }
    });
  }

  get info(): EngineInfo {
    if (this.engineInfo === undefined) {
      throw new EngineClientError('HANDSHAKE_REQUIRED', 'engine handshake has not completed');
    }
    return this.engineInfo;
  }

  static async connect(config: EngineLaunchConfig): Promise<EngineClient> {
    const client = new EngineClient(config);
    try {
      const info = await client.send('engine.info', {}, HANDSHAKE_TIMEOUT_MS);
      client.engineInfo = parseEngineInfo(info);
      return client;
    } catch (error) {
      await client.terminate();
      if (error instanceof EngineClientError) throw error;
      throw new EngineClientError('ENGINE_CRASH', 'engine handshake failed');
    }
  }

  request(
    method: string,
    params: Readonly<Record<string, unknown>>,
    deadlineMs = 30_000,
  ): Promise<unknown> {
    if (this.closing || !method || !isRecord(params)) {
      return Promise.reject(new EngineClientError('INVALID_PARAMS', 'invalid RPC request'));
    }
    return this.send(method, params, deadlineMs);
  }

  async createSnapshot(
    input: SnapshotCreateInput,
    deadlineMs = 60_000,
  ): Promise<SnapshotArtifact> {
    if (!isAbsolute(input.root) || input.root.includes('\0')) {
      throw new EngineClientError('INVALID_PARAMS', 'snapshot root must be an absolute path');
    }
    if (
      (input.maxBytes !== undefined && !isPositiveSafeInteger(input.maxBytes)) ||
      (input.maxFiles !== undefined && !isPositiveSafeInteger(input.maxFiles))
    ) {
      throw new EngineClientError('INVALID_PARAMS', 'snapshot limits must be positive integers');
    }
    if (!this.info.capabilities.snapshot) {
      throw new EngineClientError('CAPABILITY_MISSING', 'snapshot.create is unavailable');
    }

    const params: Record<string, unknown> = { root: input.root };
    if (input.maxBytes !== undefined) params['maxBytes'] = input.maxBytes;
    if (input.maxFiles !== undefined) params['maxFiles'] = input.maxFiles;
    return parseSnapshotArtifact(await this.request('snapshot.create', params, deadlineMs));
  }

  async runSandbox(
    input: SandboxRunInput,
    deadlineMs = Math.max(30_000, (input.timeoutMs ?? 30_000) + 5_000),
  ): Promise<SandboxRunResult> {
    const timeoutMs = input.timeoutMs ?? 30_000;
    if (
      !Array.isArray(input.command) ||
      input.command.length === 0 ||
      input.command.some(
        (argument) => typeof argument !== 'string' || argument.length === 0 || argument.includes('\0'),
      ) ||
      !Number.isSafeInteger(timeoutMs) ||
      timeoutMs < 1 ||
      timeoutMs > 30_000 ||
      deadlineMs <= timeoutMs
    ) {
      throw new EngineClientError('INVALID_PARAMS', 'invalid sandbox.run parameters');
    }
    if (!this.info.capabilities.sandbox.available) {
      throw new EngineClientError('CAPABILITY_MISSING', 'sandbox.run is unavailable');
    }

    return parseSandboxRunResult(
      await this.request('sandbox.run', { command: input.command, timeoutMs }, deadlineMs),
    );
  }

  async close(keepArtifacts = false): Promise<void> {
    if (this.closed) return;
    this.closing = true;
    try {
      await this.send(
        'engine.shutdown',
        { keepArtifacts },
        SHUTDOWN_TIMEOUT_MS,
      );
      const exitCode = await withTimeout(this.exitPromise, MAX_SHUTDOWN_WAIT_MS);
      if (exitCode !== 0) {
        throw new EngineClientError('ENGINE_CRASH', 'engine did not shut down cleanly');
      }
    } catch (error) {
      await this.terminate();
      if (error instanceof EngineClientError) throw error;
      throw new EngineClientError('ENGINE_CRASH', 'engine shutdown failed');
    }
  }

  private send(
    method: string,
    params: Readonly<Record<string, unknown>>,
    deadlineMs: number,
  ): Promise<unknown> {
    if (this.failure !== undefined) return Promise.reject(this.failure);
    if (this.closed || !Number.isSafeInteger(deadlineMs) || deadlineMs < 100 || deadlineMs > MAX_DEADLINE_MS) {
      return Promise.reject(new EngineClientError('INVALID_PARAMS', 'invalid RPC deadline'));
    }

    const id = randomUUID().replaceAll('-', '');
    let frame: string;
    try {
      frame = `${JSON.stringify({
        v: PROTOCOL_VERSION,
        id,
        method,
        params,
        deadlineMs,
      })}\n`;
    } catch {
      return Promise.reject(new EngineClientError('INVALID_PARAMS', 'RPC parameters are not serializable'));
    }

    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        this.pending.delete(id);
        reject(new EngineClientError('TIMEOUT', `engine request timed out: ${method}`));
      }, deadlineMs);
      this.pending.set(id, { resolve, reject, timer });
      this.child.stdin.write(frame, (error) => {
        if (error !== null && error !== undefined) {
          this.rejectRequest(
            id,
            new EngineClientError('ENGINE_CRASH', 'could not write to the engine process'),
          );
        }
      });
    });
  }

  private handleOutput(chunk: Buffer): void {
    this.stdoutBuffer = Buffer.concat([this.stdoutBuffer, chunk]);
    while (true) {
      const newline = this.stdoutBuffer.indexOf(0x0a);
      if (newline < 0) break;
      if (newline >= MAX_LINE_BYTES) {
        this.fail(new EngineClientError('FRAME_TOO_LARGE', 'engine response exceeds the frame limit'));
        this.child.kill('SIGTERM');
        return;
      }
      const frame = this.stdoutBuffer.subarray(0, newline);
      this.stdoutBuffer = Buffer.from(this.stdoutBuffer.subarray(newline + 1));
      if (frame.length === 0) continue;
      try {
        this.handleResponse(JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(frame)));
      } catch {
        this.fail(new EngineClientError('PROTOCOL_ERROR', 'engine emitted an invalid RPC response'));
        this.child.kill('SIGTERM');
        return;
      }
    }
    if (this.stdoutBuffer.length >= MAX_LINE_BYTES) {
      this.fail(new EngineClientError('FRAME_TOO_LARGE', 'engine response exceeds the frame limit'));
      this.child.kill('SIGTERM');
    }
  }

  private handleResponse(value: unknown): void {
    if (!isRecord(value) || value['v'] !== PROTOCOL_VERSION || typeof value['id'] !== 'string') {
      throw new Error('invalid response envelope');
    }
    const id = value['id'];
    const pending = this.pending.get(id);
    if (pending === undefined) return;

    if (typeof value['elapsedMs'] !== 'number' || value['elapsedMs'] < 0) {
      throw new Error('invalid response timing');
    }
    if (value['ok'] === true && 'result' in value) {
      this.pending.delete(id);
      clearTimeout(pending.timer);
      pending.resolve(value['result']);
      return;
    }
    const error = value['error'];
    if (
      value['ok'] !== false ||
      !isRecord(error) ||
      typeof error['code'] !== 'string' ||
      typeof error['message'] !== 'string'
    ) {
      throw new Error('invalid response payload');
    }
    this.pending.delete(id);
    clearTimeout(pending.timer);
    pending.reject(new EngineClientError(error['code'], error['message']));
  }

  private rejectRequest(id: string, error: EngineClientError): void {
    const pending = this.pending.get(id);
    if (pending === undefined) return;
    this.pending.delete(id);
    clearTimeout(pending.timer);
    pending.reject(error);
  }

  private captureStderr(chunk: Buffer): void {
    const combined = Buffer.concat([this.stderrTail, chunk]);
    this.stderrTail = Buffer.from(combined.subarray(-MAX_STDERR_BYTES));
  }

  private withStderr(message: string): string {
    const diagnostics = this.stderrTail
      .toString('utf8')
      .trim()
      .split(/\r?\n/)
      .slice(-50)
      .join('\n');
    return diagnostics ? `${message}\n${diagnostics}` : message;
  }

  private fail(error: EngineClientError): void {
    this.failure ??= error;
    for (const [id, pending] of this.pending) {
      this.pending.delete(id);
      clearTimeout(pending.timer);
      pending.reject(this.failure);
    }
  }

  private async terminate(): Promise<void> {
    if (!this.closed) {
      this.child.kill('SIGTERM');
      await withTimeout(this.exitPromise, 500).catch(() => undefined);
    }
    if (!this.closed) {
      this.child.kill('SIGKILL');
      await withTimeout(this.exitPromise, 1_000).catch(() => undefined);
    }
  }
}

function validateLaunchConfig(config: EngineLaunchConfig): void {
  if (
    !config.executable ||
    config.args.some((argument) => argument.includes('\0')) ||
    !isAbsolute(config.cwd) ||
    Object.values(config.env).some((value) => value.includes('\0'))
  ) {
    throw new EngineClientError('INVALID_PARAMS', 'invalid engine launch configuration');
  }
}

function parseEngineInfo(value: unknown): EngineInfo {
  if (!isRecord(value) || value['protocolVersion'] !== PROTOCOL_VERSION) {
    throw new EngineClientError('ENGINE_VERSION', 'engine protocol version is incompatible');
  }
  const limits = value['limits'];
  const capabilities = value['capabilities'];
  if (
    typeof value['engineVersion'] !== 'string' ||
    typeof value['pythonVersion'] !== 'string' ||
    typeof value['platform'] !== 'string' ||
    !isRecord(limits) ||
    !isRecord(capabilities)
  ) {
    throw new EngineClientError('PROTOCOL_ERROR', 'engine.info response is incomplete');
  }

  const sandbox = capabilities['sandbox'];
  if (!isRecord(sandbox) || typeof sandbox['available'] !== 'boolean') {
    throw new EngineClientError('PROTOCOL_ERROR', 'engine.info sandbox capability is invalid');
  }
  const runtime = sandbox['runtime'];
  if (runtime !== null && runtime !== 'docker' && runtime !== 'podman') {
    throw new EngineClientError('PROTOCOL_ERROR', 'engine.info runtime is invalid');
  }
  const limitsResult = {
    maxLineBytes: positiveInteger(limits['maxLineBytes']),
    maxSessionBytes: positiveInteger(limits['maxSessionBytes']),
    maxConcurrency: positiveInteger(limits['maxConcurrency']),
    maxQueue: nonNegativeInteger(limits['maxQueue']),
    maxDeadlineMs: positiveInteger(limits['maxDeadlineMs']),
  };
  const booleanCapabilities = {
    unicode: booleanValue(capabilities['unicode']),
    snapshot: booleanValue(capabilities['snapshot']),
    trace: booleanValue(capabilities['trace']),
    mcpProbe: booleanValue(capabilities['mcpProbe']),
    redact: booleanValue(capabilities['redact']),
  };
  const ast = capabilities['ast'];
  if (!Array.isArray(ast) || ast.some((language) => typeof language !== 'string')) {
    throw new EngineClientError('PROTOCOL_ERROR', 'engine.info AST capability is invalid');
  }

  return {
    protocolVersion: PROTOCOL_VERSION,
    engineVersion: value['engineVersion'],
    pythonVersion: value['pythonVersion'],
    platform: value['platform'],
    limits: limitsResult,
    capabilities: {
      ...booleanCapabilities,
      ast,
      sandbox: {
        available: sandbox['available'],
        runtime,
        runtimeVersion: nullableString(sandbox['runtimeVersion']),
        imageDigest: nullableString(sandbox['imageDigest']),
      },
    },
  };
}

function parseSnapshotArtifact(value: unknown): SnapshotArtifact {
  if (
    !isRecord(value) ||
    typeof value['tarPath'] !== 'string' ||
    !isAbsolute(value['tarPath']) ||
    value['tarPath'].includes('\0') ||
    typeof value['sha256'] !== 'string' ||
    !/^[a-f0-9]{64}$/.test(value['sha256'])
  ) {
    throw new EngineClientError('PROTOCOL_ERROR', 'snapshot.create response is invalid');
  }

  const fileCount = nonNegativeInteger(value['fileCount'], 'snapshot.create result count');
  const bytes = nonNegativeInteger(value['bytes'], 'snapshot.create result count');
  return {
    tarPath: value['tarPath'],
    sha256: value['sha256'],
    fileCount,
    bytes,
  };
}

function parseSandboxRunResult(value: unknown): SandboxRunResult {
  if (
    !isRecord(value) ||
    typeof value['exitCode'] !== 'number' ||
    !Number.isSafeInteger(value['exitCode']) ||
    typeof value['timedOut'] !== 'boolean'
  ) {
    throw new EngineClientError('PROTOCOL_ERROR', 'sandbox.run response is invalid');
  }
  return {
    exitCode: value['exitCode'],
    timedOut: value['timedOut'],
  };
}

function positiveInteger(value: unknown): number {
  if (typeof value !== 'number' || !Number.isSafeInteger(value) || value <= 0) {
    throw new EngineClientError('PROTOCOL_ERROR', 'engine.info limit is invalid');
  }
  return value;
}

function isPositiveSafeInteger(value: number): boolean {
  return Number.isSafeInteger(value) && value > 0;
}

function nonNegativeInteger(value: unknown, label = 'engine.info limit'): number {
  if (typeof value !== 'number' || !Number.isSafeInteger(value) || value < 0) {
    throw new EngineClientError('PROTOCOL_ERROR', `${label} is invalid`);
  }
  return value;
}

function booleanValue(value: unknown): boolean {
  if (typeof value !== 'boolean') {
    throw new EngineClientError('PROTOCOL_ERROR', 'engine.info capability is invalid');
  }
  return value;
}

function nullableString(value: unknown): string | null {
  if (value !== null && typeof value !== 'string') {
    throw new EngineClientError('PROTOCOL_ERROR', 'engine.info capability metadata is invalid');
  }
  return value;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function withTimeout<T>(promise: Promise<T>, timeoutMs: number): Promise<T> {
  return new Promise((resolve, reject) => {
    const timer = setTimeout(
      () => reject(new EngineClientError('TIMEOUT', 'engine process did not exit in time')),
      timeoutMs,
    );
    promise.then(
      (value) => {
        clearTimeout(timer);
        resolve(value);
      },
      (error: unknown) => {
        clearTimeout(timer);
        reject(error);
      },
    );
  });
}
