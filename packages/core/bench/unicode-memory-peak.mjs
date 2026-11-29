import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { Worker, isMainThread, parentPort, workerData } from 'node:worker_threads';
import { discover } from '../dist/index.js';

const MiB = 1024 * 1024;
const invisibleCount = Math.floor(MiB / Buffer.byteLength('\u200b'));
const budgetBytes = 50_000_000;
const sampleIntervalMs = 1;

if (isMainThread) {
  const collectGarbage = globalThis.gc;
  if (typeof collectGarbage !== 'function') {
    throw new Error('run with --expose-gc to measure transient RSS');
  }

  const root = await mkdtemp(join(tmpdir(), 'agentseal-unicode-peak-'));
  try {
    const fileBytes = await writeInput(root);
    collectGarbage();
    const measurement = await measurePeakRss(root, collectGarbage);
    const rssIncreaseBytes = measurement.peakRssBytes - measurement.baselineRssBytes;
    const report = measurement.result;

    if (
      report.artifactCount !== 1 ||
      report.artifactBytes !== fileBytes ||
      report.inventoryTruncated ||
      report.invisibleCount !== invisibleCount ||
      report.reportedRuns !== 1000 ||
      !report.reportTruncated
    ) {
      throw new Error('inventory did not return the expected bounded Unicode report');
    }

    console.log(
      JSON.stringify({
        metric: 'sampled process RSS increase during a maximum-sized Unicode scan',
        sampleIntervalMs,
        sampleCount: measurement.sampleCount,
        elapsedMs: measurement.elapsedMs,
        fileBytes,
        invisibleCount,
        reportedRuns: report.reportedRuns,
        baselineRssBytes: measurement.baselineRssBytes,
        peakRssBytes: measurement.peakRssBytes,
        rssIncreaseBytes,
        budgetBytes,
      }),
    );
    if (rssIncreaseBytes > budgetBytes) {
      throw new Error(`transient RSS increase ${rssIncreaseBytes}B exceeded ${budgetBytes}B`);
    }
  } finally {
    await rm(root, { recursive: true, force: true });
  }
} else {
  const collectGarbage = globalThis.gc;
  if (typeof collectGarbage !== 'function' || parentPort === null) {
    throw new Error('worker requires exposed GC and a parent port');
  }

  collectGarbage();
  parentPort.once('message', async (message) => {
    if (message.type !== 'scan') return;

    const inventory = await discover({ root: workerData.root });
    const artifact = inventory.artifacts[0];
    const report = inventory.unicode[0]?.report;
    if (artifact === undefined || report === undefined) {
      throw new Error('inventory did not produce the expected artifact and Unicode report');
    }

    parentPort.postMessage({
      type: 'result',
      artifactCount: inventory.artifacts.length,
      artifactBytes: artifact.size,
      inventoryTruncated: inventory.truncated,
      invisibleCount: report.counts.cf,
      reportedRuns: report.runs.length,
      reportTruncated: report.truncated,
    });
    parentPort.close();
  });
  parentPort.postMessage({ type: 'ready' });
}

async function writeInput(root) {
  const content = '\u200b'.repeat(invisibleCount);
  const fileBytes = Buffer.byteLength(content);
  await writeFile(join(root, 'CLAUDE.md'), content);
  return fileBytes;
}

function measurePeakRss(root, collectGarbage) {
  const worker = new Worker(new URL(import.meta.url), {
    workerData: { root },
  });

  return new Promise((resolve, reject) => {
    let baselineRssBytes;
    let peakRssBytes = 0;
    let sampleCount = 0;
    let elapsedMs = 0;
    let startedAt;
    let result;
    let sampler;

    const sample = () => {
      const rssBytes = process.memoryUsage.rss();
      peakRssBytes = Math.max(peakRssBytes, rssBytes);
      sampleCount += 1;
    };

    worker.on('message', (message) => {
      if (message.type === 'ready') {
        collectGarbage();
        baselineRssBytes = process.memoryUsage.rss();
        peakRssBytes = baselineRssBytes;
        sampleCount = 1;
        startedAt = Date.now();
        sampler = setInterval(sample, sampleIntervalMs);
        worker.postMessage({ type: 'scan' });
      } else if (message.type === 'result') {
        sample();
        elapsedMs = Date.now() - startedAt;
        result = message;
      }
    });
    worker.on('error', (error) => {
      clearInterval(sampler);
      reject(error);
    });
    worker.on('exit', (code) => {
      clearInterval(sampler);
      sample();
      if (code !== 0) {
        reject(new Error(`Unicode memory worker exited with code ${code}`));
      } else if (baselineRssBytes === undefined || result === undefined) {
        reject(new Error('Unicode memory worker exited without a measurement'));
      } else {
        resolve({ baselineRssBytes, peakRssBytes, sampleCount, elapsedMs, result });
      }
    });
  });
}
