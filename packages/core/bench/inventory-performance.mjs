import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { performance } from 'node:perf_hooks';
import { discover } from '../dist/index.js';

const runs = 3;
const cases = [
  { count: 500, budgetMs: 400 },
  { count: 5000, budgetMs: 1500 },
];

for (const { count, budgetMs } of cases) {
  const root = await mkdtemp(join(tmpdir(), 'agentseal-inventory-bench-'));
  try {
    for (let start = 0; start < count; start += 100) {
      const end = Math.min(start + 100, count);
      await Promise.all(
        Array.from({ length: end - start }, (_, offset) => {
          const index = start + offset;
          const name = `artifact-${String(index).padStart(5, '0')}.md`;
          return writeFile(join(root, name), 'x');
        }),
      );
    }

    const samples = [];
    for (let run = 0; run < runs; run += 1) {
      const started = performance.now();
      const inventory = await discover({ root, include: ['**/*'] });
      const elapsedMs = performance.now() - started;
      if (inventory.artifacts.length !== count || inventory.truncated) {
        throw new Error(
          `expected ${count} complete artifacts, got ${inventory.artifacts.length}` +
            (inventory.truncated ? ' (truncated)' : ''),
        );
      }
      samples.push(elapsedMs);
    }

    samples.sort((a, b) => a - b);
    const medianMs = samples[Math.floor(samples.length / 2)];
    console.log(
      JSON.stringify({
        count,
        medianMs: Number(medianMs.toFixed(2)),
        budgetMs,
        samplesMs: samples.map((sample) => Number(sample.toFixed(2))),
      }),
    );
    if (medianMs >= budgetMs) {
      throw new Error(`inventory median ${medianMs.toFixed(2)}ms exceeded ${budgetMs}ms`);
    }
  } finally {
    await rm(root, { recursive: true, force: true });
  }
}
