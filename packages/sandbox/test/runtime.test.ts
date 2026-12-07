import { describe, expect, it } from 'vitest';
import {
  detectSandboxRuntime,
  parseRuntimeVersion,
  SANDBOX_IMAGE_DIGEST,
  SANDBOX_IMAGE_REFERENCE,
  type RuntimeProbe,
} from '../src/runtime.js';

function probe(results: Record<string, string>): RuntimeProbe {
  return async (binary) => {
    const output = results[binary];
    if (output === undefined) throw new Error(`${binary} unavailable`);
    return output;
  };
}

describe('sandbox runtime detection', () => {
  it('prefers Docker when auto detection finds both runtimes', async () => {
    const result = await detectSandboxRuntime(
      'auto',
      probe({ docker: 'Docker version 27.5.1, build abc', podman: '5.4.0' }),
    );

    expect(result).toEqual({
      available: true,
      runtime: 'docker',
      version: '27.5.1',
      image: `${SANDBOX_IMAGE_REFERENCE}@${SANDBOX_IMAGE_DIGEST}`,
    });
  });

  it('falls back to Podman when Docker is unavailable', async () => {
    const result = await detectSandboxRuntime(
      'auto',
      probe({ podman: 'podman version 5.4.2' }),
    );

    expect(result.available).toBe(true);
    expect(result.runtime).toBe('podman');
    expect(result.version).toBe('5.4.2');
  });

  it('uses an explicit runtime without falling back', async () => {
    await expect(
      detectSandboxRuntime('docker', probe({ podman: '5.4.2' })),
    ).rejects.toMatchObject({ code: 'SANDBOX_RUNTIME_UNAVAILABLE' });
  });

  it('rejects runtimes below the minimum supported version', async () => {
    await expect(
      detectSandboxRuntime('docker', probe({ docker: 'Docker version 19.03.0, build abc' })),
    ).rejects.toMatchObject({ code: 'SANDBOX_RUNTIME_VERSION_UNSUPPORTED' });
  });

  it('reports no runtime without checking when configured to none', async () => {
    const result = await detectSandboxRuntime(
      'none',
      probe({ docker: 'Docker version 27.5.1, build abc' }),
    );

    expect(result).toEqual({
      available: false,
      runtime: 'none',
      version: null,
      image: `${SANDBOX_IMAGE_REFERENCE}@${SANDBOX_IMAGE_DIGEST}`,
    });
  });

  it('parses Docker and Podman version strings', () => {
    expect(parseRuntimeVersion('Docker version 27.5.1, build abc', 'docker')).toBe('27.5.1');
    expect(parseRuntimeVersion('podman version 5.4.2', 'podman')).toBe('5.4.2');
  });

  it('uses a full 64-character sha256 digest', () => {
    expect(SANDBOX_IMAGE_DIGEST).toMatch(/^sha256:[a-f0-9]{64}$/);
  });
});
