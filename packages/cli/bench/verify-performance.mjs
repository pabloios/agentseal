import { mkdtemp, mkdir, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { performance } from 'node:perf_hooks';
import { DEFAULT_CONFIG } from '../../core/dist/index.js';
import { createLock } from '../dist/lock.js';
import { verifyLock } from '../dist/verify.js';

const artifactCount = 500;
const runs = 3;
const budgetMs = 300;
const root = await mkdtemp(join(tmpdir(), 'agentseal-verify-bench-'));

try {
  const artifacts = join(root, 'artifacts');
  await mkdir(artifacts);
  for (let start = 0; start < artifactCount; start += 100) {
    await Promise.all(
      Array.from({ length: Math.min(100, artifactCount - start) }, (_, offset) => {
        const index = start + offset;
        const name = `artifact-${String(index).padStart(4, '0')}.md`;
        return writeFile(join(artifacts, name), `content ${index}\n`);
      }),
    );
  }
  await writeFile(
    join(root, 'agentseal.config.json'),
    JSON.stringify({
      ...DEFAULT_CONFIG,
      artifacts: {
        ...DEFAULT_CONFIG.artifacts,
        include: ['artifacts/**/*.md'],
        exclude: ['agentseal.config.json'],
      },
    }),
  );

  const lockfile = await createLock(root);
  if (lockfile.entries.length !== artifactCount) {
    throw new Error(`expected ${artifactCount} lock entries, got ${lockfile.entries.length}`);
  }

  const samples = [];
  for (let run = 0; run < runs; run += 1) {
    const started = performance.now();
    const result = await verifyLock(root);
    samples.push(performance.now() - started);
    if (!result.ok || result.entriesChecked !== artifactCount) {
      throw new Error('verify did not produce a clean 500-artifact result');
    }
  }

  samples.sort((a, b) => a - b);
  const medianMs = samples[Math.floor(samples.length / 2)];
  console.log(
    JSON.stringify({
      metric: 'verify 500 artifacts',
      medianMs: Number(medianMs.toFixed(2)),
      samplesMs: samples.map((sample) => Number(sample.toFixed(2))),
      budgetMs,
    }),
  );
  if (medianMs >= budgetMs) {
    throw new Error(`verify median ${medianMs.toFixed(2)}ms exceeded ${budgetMs}ms`);
  }
} finally {
  await rm(root, { recursive: true, force: true });
}
