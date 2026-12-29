/**
 * @fileoverview Shared, bounded downloads of public FIRST score archives.
 * @module services/epss/snapshot
 */
import { pipeline } from 'node:stream/promises';
import { createGunzip } from 'node:zlib';
import type { Context } from '@cyanheads/mcp-ts-core';
import { JsonRpcErrorCode, McpError, serviceUnavailable } from '@cyanheads/mcp-ts-core/errors';
import { BoundedCache, createPacer, withRetry } from '@cyanheads/mcp-ts-core/utils';
import { checkSignal, localValidationError, safeError } from './errors.js';
import { modelHeaderUrl, openScoreFile, parseModelHeader, waitForSignal } from './model-header.js';
import { FIRST_SCORE_DATE, isCalendarDate, isCve, upstreamShape } from './normalization.js';

/** Immutable CVE-ordered lines. Only the returned page needs per-row objects. */
export interface Snapshot {
  csv: string;
  date: string;
  modelVersion?: string;
  places: number;
  starts: Uint32Array;
}

const maxDecodedBytes = 64 * 1024 * 1024;
const maxCompressedBytes = 16 * 1024 * 1024;
// Full archives include validation and indexing. Both must fit the 45-second call budget.
const attemptMs = 20000;

/** Expand FIRST's scientific notation without rounding historic long decimals. */
export function decimal(value: string): string {
  if (/^(?:0(?:\.\d+)?|1(?:\.0+)?)$/.test(value)) return value;
  const scientific = /^(\d)(?:\.(\d+))?[eE]-(\d+)$/.exec(value);
  if (!scientific) upstreamShape();
  const places = Number(scientific[3]);
  if (!places || places > 324) upstreamShape();
  return `0.${'0'.repeat(places - 1)}${scientific[1]}${scientific[2] ?? ''}`;
}

function fileDate(date: string): string {
  if (
    !isCalendarDate(date) ||
    date < FIRST_SCORE_DATE ||
    date > new Date().toISOString().slice(0, 10)
  )
    upstreamShape();
  return date;
}

async function parseCsv(
  source: AsyncIterable<Uint8Array>,
  expectedDate: string | undefined,
  signal: AbortSignal,
): Promise<Snapshot> {
  const parts: string[] = [];
  const offsets: number[] = [];
  let date = expectedDate;
  let modelVersion: string | undefined;
  let columns = 0;
  let bytes = 0;
  let places = 0;
  const line = (value: string, offset: number) => {
    if (value.length > 1024) upstreamShape();
    if (!columns) {
      if (/^\s*<(?:!doctype\s+html|html[\s>])/i.test(value))
        throw serviceUnavailable('FIRST returned an HTML availability page.');
      if (value.startsWith('#') && !modelVersion) {
        let metadata: ReturnType<typeof parseModelHeader>;
        try {
          metadata = parseModelHeader(value);
        } catch {
          upstreamShape();
        }
        if (date && date !== metadata.scoreDate) upstreamShape();
        date = fileDate(metadata.scoreDate);
        modelVersion = metadata.modelVersion;
        return;
      }
      if (value === 'cve,epss') columns = 2;
      else if (value === 'cve,epss,percentile') columns = 3;
      else upstreamShape();
      return;
    }
    const fields = value.split(',');
    const [id, score, percentile] = fields;
    if (fields.length !== columns || !id || !isCve(id) || !score) upstreamShape();
    const epss = decimal(score);
    places = Math.max(places, epss.length - 2);
    if (percentile !== undefined) decimal(percentile);
    offsets.push(offset);
  };
  let pending = '';
  for await (const chunk of source) {
    checkSignal(signal);
    const base = bytes - pending.length;
    bytes += chunk.byteLength;
    if (bytes > maxDecodedBytes) upstreamShape();
    const part = Buffer.from(chunk.buffer, chunk.byteOffset, chunk.byteLength).toString('latin1');
    parts.push(part);
    const text = pending + part;
    let start = 0;
    for (let end = text.indexOf('\n'); end !== -1; end = text.indexOf('\n', start)) {
      line(text.slice(start, text[end - 1] === '\r' ? end - 1 : end), base + start);
      start = end + 1;
    }
    pending = text.slice(start);
    if (pending.length > 1024) upstreamShape();
  }
  if (pending) line(pending, bytes - pending.length);
  if (!offsets.length || !date) upstreamShape();
  const csv = parts.join('');
  const idAt = (start: number) => csv.slice(start, csv.indexOf(',', start));
  // Real files have out-of-order runs. Sort only offsets, keeping one copy of the CSV.
  offsets.sort((a, b) => {
    const x = idAt(a);
    const y = idAt(b);
    return x < y ? -1 : x > y ? 1 : 0;
  });
  let previous = '';
  for (const start of offsets) {
    const id = idAt(start);
    if (id === previous) upstreamShape();
    previous = id;
  }
  return {
    csv,
    starts: Uint32Array.from(offsets),
    places,
    date,
    ...(modelVersion ? { modelVersion } : {}),
  };
}

async function readBody(
  body: ReadableStream<Uint8Array>,
  date: string | undefined,
  signal: AbortSignal,
) {
  const reader = body.getReader();
  try {
    let prefix = Buffer.alloc(0);
    while (prefix.length < 2) {
      const chunk = await waitForSignal(reader.read(), signal);
      if (chunk.done || chunk.value.length > maxDecodedBytes) upstreamShape();
      prefix = Buffer.concat([prefix, chunk.value]);
    }
    const gzip = prefix[0] === 31 && prefix[1] === 139;
    async function* chunks() {
      let size = 0;
      let data: Uint8Array = prefix;
      while (true) {
        size += data.byteLength;
        if (size > (gzip ? maxCompressedBytes : maxDecodedBytes)) upstreamShape();
        yield data;
        const next = await waitForSignal(reader.read(), signal);
        if (next.done) return;
        data = next.value;
      }
    }
    if (!gzip) return await parseCsv(chunks(), date, signal);
    return await pipeline(chunks(), createGunzip(), (stream) => parseCsv(stream, date, signal), {
      signal,
    });
  } catch (error) {
    checkSignal(signal);
    if (error instanceof Error && 'code' in error && String(error.code).startsWith('Z_'))
      upstreamShape();
    throw error;
  } finally {
    try {
      await waitForSignal(reader.cancel(), signal);
    } catch {
      // A failed body also rejects cancellation. Preserve its original failure.
    } finally {
      reader.releaseLock();
    }
  }
}

async function download(date: string | undefined, ctx: Context, signal: AbortSignal) {
  const controller = new AbortController();
  const attempt = AbortSignal.any([signal, controller.signal]);
  const timer = setTimeout(() => controller.abort(), attemptMs);
  try {
    const { body, redirectDate } = await openScoreFile(
      modelHeaderUrl(date),
      ctx,
      attempt,
      Date.now() + attemptMs,
      (url) => {
        const dated = /scores-(\d{4}-\d{2}-\d{2})\.csv\.gz$/.exec(url.pathname)?.[1];
        if (date && date !== dated) upstreamShape();
        // Release the current URL's download slot before joining a dated request.
        return !date && dated ? fileDate(dated) : undefined;
      },
    );
    if (redirectDate) return redirectDate;
    if (!body) upstreamShape();
    return await readBody(body, date, attempt);
  } catch (error) {
    checkSignal(signal);
    if (controller.signal.aborted)
      throw new McpError(JsonRpcErrorCode.Timeout, 'FIRST archive request timed out.', {
        retryable: true,
        errorSource: 'FetchTimeout',
      });
    const status = error instanceof McpError ? error.data?.status : undefined;
    if (date && (status === 403 || status === 404))
      throw localValidationError(`FIRST EPSS snapshot ${date} is unavailable.`, {
        reason: 'snapshot_unavailable',
        status,
      });
    throw safeError(error, 'snapshot');
  } finally {
    clearTimeout(timer);
    controller.abort();
  }
}

/** Shared archive reads are independent of each subscriber's cancellation. */
export class SnapshotStore {
  // Cache reads change eviction order. Only touch the current entry when it can satisfy this date.
  private currentDate: string | undefined;
  private readonly files = new BoundedCache<Snapshot>({
    name: 'first_epss_files',
    maxEntries: 2,
    maxBytes: 128 * 1024 * 1024,
    ttlMs: 900000,
    sizeOf: (file) => 2 * file.csv.length + file.starts.byteLength,
  });
  private readonly downloads = createPacer({
    name: 'first_epss_files',
    maxConcurrent: 2,
    maxQueueDepth: 16,
  });

  /** Pin continuation calls to the score date even when the initial URL was current. */
  async get(date: string | undefined, ctx: Context, signal: AbortSignal): Promise<Snapshot> {
    checkSignal(signal);
    if (date && date === this.currentDate) {
      const latest = this.files.get('current');
      if (latest?.date === date) return latest;
    }
    const file = await this.files.getOrLoad(
      date ?? 'current',
      async (loadSignal) => {
        const result = await withRetry(
          ({ signal: attempt }) =>
            this.downloads.run(() => download(date, ctx, attempt), { signal: attempt }),
          {
            signal: loadSignal,
            context: ctx,
            operation: 'FIRST EPSS archive',
            maxRetries: 2,
            baseDelayMs: 1000,
            maxDelayMs: 10000,
            jitter: 0.25,
            deadlineMs: 45000,
          },
        );
        return typeof result === 'string' ? this.get(result, ctx, loadSignal) : result;
      },
      { signal },
    );
    if (!date) this.currentDate = file.date;
    return file;
  }
}
