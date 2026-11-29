import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { discover } from '../dist/index.js';

const collectGarbage = globalThis.gc;
if (typeof collectGarbage !== 'function') {
  throw new Error('run with --expose-gc to measure retained heap');
}

const invisibleCount = 1000;
const budgetBytes = 50_000_000;
const sampleCount = 5;
const root = await mkdtemp(join(tmpdir(), 'agentseal-unicode-memory-'));

try {
  await writeFile(join(root, 'CLAUDE.md'), '\u200b'.repeat(invisibleCount));

  const samples = [];
  let inventory;
  for (let sample = 0; sample < sampleCount; sample += 1) {
    inventory = undefined;
    collectGarbage();
    const heapBefore = process.memoryUsage().heapUsed;
    inventory = await discover({ root, include: ['**/*'] });
    collectGarbage();
    const retainedBytes = process.memoryUsage().heapUsed - heapBefore;
    const report = inventory.unicode[0]?.report;

    if (
      report?.counts.cf !== invisibleCount ||
      report.runs.length !== invisibleCount ||
      report.truncated
    ) {
      throw new Error('inventory did not report all 1,000 invisible characters');
    }
    samples.push(retainedBytes);
  }

  const maxRetainedBytes = Math.max(...samples);
  console.log(
    JSON.stringify({
      metric: 'retained heap delta after explicit GC',
      invisibleCount,
      sampleCount,
      samplesBytes: samples,
      maxRetainedBytes,
      budgetBytes,
    }),
  );
  if (maxRetainedBytes > budgetBytes) {
    throw new Error(`retained heap ${maxRetainedBytes}B exceeded ${budgetBytes}B`);
  }
} finally {
  await rm(root, { recursive: true, force: true });
}
