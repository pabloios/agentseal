import { afterEach, describe, expect, it } from 'vitest';
import { loadBaseline } from '../src/config/baseline.js';
import { put, tempProject, type TempProject } from './helpers.js';

let project: TempProject | undefined;

afterEach(async () => {
  await project?.cleanup();
  project = undefined;
});

async function setup(): Promise<string> {
  project = await tempProject();
  return project.root;
}

describe('loadBaseline', () => {
  it('loads unique finding fingerprints from a previous v1 report', async () => {
    const root = await setup();
    const first = 'a'.repeat(64);
    const second = 'b'.repeat(64);
    await put(
      root,
      'baseline.json',
      JSON.stringify({
        schemaVersion: '1',
        findings: [{ fingerprint: first }, { fingerprint: second }, { fingerprint: first }],
      }),
    );

    await expect(loadBaseline(`${root}/baseline.json`)).resolves.toEqual(new Set([first, second]));
  });

  it('rejects unsupported report versions and invalid fingerprints', async () => {
    const root = await setup();
    const path = `${root}/baseline.json`;
    await put(root, 'baseline.json', JSON.stringify({ schemaVersion: '2', findings: [] }));
    await expect(loadBaseline(path)).rejects.toThrow(/schemaVersion/);

    await put(
      root,
      'baseline.json',
      JSON.stringify({ schemaVersion: '1', findings: [{ fingerprint: 'not-a-digest' }] }),
    );
    await expect(loadBaseline(path)).rejects.toThrow(/findings\[0\]\.fingerprint/);
  });
});
