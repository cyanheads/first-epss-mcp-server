/**
 * @fileoverview Bounded FIRST EPSS lookup transport and normalized domain service.
 * @module services/epss/epss-service
 */
import type { Context } from '@cyanheads/mcp-ts-core';
import { serviceUnavailable } from '@cyanheads/mcp-ts-core/errors';
import { createPacer, withRetry } from '@cyanheads/mcp-ts-core/utils';
import { requestApi } from './api-request.js';
import { withCallDeadline } from './call-deadline.js';
import { checkSignal, safeError } from './errors.js';
import { lookupBatch, type RequestBudget } from './lookup-batch.js';
import { ModelHeaderCache, modelHeaderUrl } from './model-header.js';
import {
  compareScores,
  MODEL_SCHEDULE_VERIFIED_AT,
  MODEL_TRANSITIONS,
  normalizeBatch,
  normalizeDate,
  record,
  upstreamShape,
} from './normalization.js';
import { queryThreshold } from './threshold.js';
import type {
  BatchInput,
  HeaderMetadata,
  HistoryInput,
  ModelMetadata,
  Provenance,
  Score,
  ScoresResult,
  ThresholdInput,
  ThresholdResult,
  TimeseriesResult,
} from './types.js';

/** Fixed keyless FIRST API endpoint. */
export const API_URL = 'https://api.first.org/data/v1/epss';
/** Published model schedule source. */
export const MODEL_SCHEDULE_URL = 'https://www.first.org/epss/data';
function missingGuidance(date: string | undefined): string {
  return date
    ? `FIRST returned no score for this ID on ${date}. Check the CVE record. If scoring began afterward, retry epss_get_scores without date or with a later date. If the CVE was dropped, retry epss_get_scores with an earlier date.`
    : 'FIRST returned no score for this ID in the latest snapshot. Check the CVE record. It may be too new to score, dropped after rejection, or nonexistent. For a dropped CVE, retry epss_get_scores with an earlier date.';
}
const firstV2Date = MODEL_TRANSITIONS[1].date;
const coverageNotice =
  "No requested CVEs were returned by EPSS. Call epss_list_reference with topic='coverage' before interpreting the missing scores.";
const metadataRecovery =
  "Call epss_list_reference with topic='models' for documented model publishing dates, or retry the same lookup later.";
const datedMetadataRecovery = (date: string) =>
  `Call epss_list_reference with topic='models' for documented model publishing dates, or retry with date=${date}.`;
const pacer = createPacer({
  name: 'first_epss',
  minStartGapMs: 100,
  maxConcurrent: 1,
  maxQueueDepth: 100,
  cooldown: { baseMs: 1000, maxMs: 10000 },
});

interface Envelope {
  data: unknown[];
  total: number;
}

function integer(value: unknown): number {
  if (typeof value !== 'number' || !Number.isSafeInteger(value) || value < 0) upstreamShape();
  return value;
}

function parseEnvelope(value: unknown, offset: number, limit: number): Envelope {
  const raw = record(value);
  if (raw.status !== 'OK' || raw['status-code'] !== 200 || !Array.isArray(raw.data))
    upstreamShape();
  const total = integer(raw.total);
  const returnedOffset = integer(raw.offset);
  const returnedLimit = integer(raw.limit);
  if (
    returnedOffset !== offset ||
    returnedLimit !== limit ||
    raw.data.length > limit ||
    (raw.data.length > 0 && offset + raw.data.length > total) ||
    (!raw.data.length && offset < total)
  )
    upstreamShape();
  return { total, data: raw.data };
}

/** Real transport seam: tests replace global fetch beneath framework timeout/status handling. */
export class EpssService {
  private headers = new ModelHeaderCache();

  /** Retrieve up to 500 canonical identifiers with explicit omissions and deferrals. */
  getScores(input: BatchInput, ctx: Context): Promise<ScoresResult> {
    return withCallDeadline(ctx, 'scores', async (signal) => {
      const result = await this.batch(input, false, ctx, signal);
      return {
        ...result.accounting,
        scores: result.items.map((item) => item.current).sort(compareScores),
        provenance: result.provenance,
        notices: result.notices,
      };
    });
  }

  /** Retrieve up to 50 anchors with normalized preceding observations. */
  getTimeseries(input: HistoryInput, ctx: Context): Promise<TimeseriesResult> {
    return withCallDeadline(ctx, 'scores', async (signal) => {
      const result = await this.batch(input, true, ctx, signal);
      return {
        ...result.accounting,
        ...(result.range ? { range: result.range } : {}),
        coverageThrough: result.coverageThrough,
        items: result.items.sort((a, b) => compareScores(a.current, b.current)),
        provenance: result.provenance,
        notices: result.notices,
      };
    });
  }

  /** Inspect one candidate page, sharing the deadline across any tie recovery. */
  queryThreshold(input: ThresholdInput, ctx: Context): Promise<ThresholdResult> {
    return withCallDeadline(ctx, 'scores', (signal) =>
      queryThreshold(
        input,
        (params, offset, limit) => this.request(params, offset, limit, ctx, signal),
        (scores, date) => this.attribute(scores, date, ctx, signal),
      ),
    );
  }

  private request(
    params: URLSearchParams,
    offset: number,
    limit: number,
    ctx: Context,
    signal: AbortSignal,
    budget?: RequestBudget,
  ): Promise<Envelope> {
    return withRetry(
      async ({ signal: attemptSignal }) => {
        try {
          return await pacer.run(
            async () => {
              checkSignal(attemptSignal);
              if (budget) budget.remaining--;
              const text = await requestApi(
                `${API_URL}?${params}`,
                attemptSignal,
                params.get('date') ?? undefined,
              );
              if (/^\s*<(?:!doctype\s+html|html[\s>])/i.test(text))
                throw serviceUnavailable('FIRST EPSS returned an HTML availability page.');
              let value: unknown;
              try {
                value = JSON.parse(text);
              } catch {
                upstreamShape();
              }
              return parseEnvelope(value, offset, limit);
            },
            { signal: attemptSignal },
          );
        } catch (error) {
          checkSignal(attemptSignal);
          throw safeError(error, 'scores');
        }
      },
      {
        maxRetries: budget ? Math.min(2, budget.remaining - budget.reserved - 1) : 2,
        baseDelayMs: 1000,
        jitter: 0.25,
        maxDelayMs: 10000,
        signal,
        operation: 'FIRST EPSS lookup',
        context: ctx,
      },
    );
  }

  private async batch(input: HistoryInput, history: boolean, ctx: Context, signal: AbortSignal) {
    const date = normalizeDate(input.date);
    const batch = normalizeBatch(input.cves, history ? 50 : 500, input.batchOffset);
    const startDate = history ? normalizeDate(input.startDate) : undefined;
    const { items, pinnedDate, range } = await lookupBatch(
      batch.validCves,
      date,
      history,
      (params, limit, budget) => {
        checkSignal(signal);
        return this.request(params, 0, limit, ctx, signal, budget);
      },
      startDate,
      input.interval,
    );
    const returned = new Set(items.map((item) => item.current.cve));
    const invalid = new Map(batch.unscoredCves.map((item) => [item.cve, item]));
    const accounting = {
      requestedCount: batch.requestedCount,
      processedCount: batch.processedCount,
      duplicateCount: batch.duplicateCount,
      deferredCves: batch.deferredCves,
      unscoredCves: batch.processedCves
        .filter((cve) => !returned.has(cve))
        .map((cve) => {
          const entry = invalid.get(cve) ?? {
            cve,
            reason: 'not_returned' as const,
            guidance:
              pinnedDate && pinnedDate < firstV2Date && Number(cve.slice(4, 8)) < 2017
                ? `EPSS v1 scored only CVEs from 2017 onward. Retry epss_get_scores with date on or after ${firstV2Date}.`
                : missingGuidance(date),
          };
          return {
            ...entry,
            guidance: entry.guidance.replaceAll(
              'epss_get_scores',
              history ? 'epss_get_timeseries' : 'epss_get_scores',
            ),
          };
        }),
    };
    const { provenance, notices, coverageThrough } = await this.attribute(
      items.flatMap((item) => [item.current, ...item.series]),
      date,
      ctx,
      signal,
      history ? items.map((item) => item.current.date) : undefined,
    );
    if (history && !startDate && input.interval)
      notices.push('interval was ignored. Supply startDate to sample a date range.');
    if (range?.previousAnchorDate)
      notices.push(
        'Partial history. Peaks, gaps, deltas and model changes cover only this page. Continue with range.previousAnchorDate.',
      );
    if (range && items.some((item) => item.current.date !== range.anchorDate))
      notices.push(
        'For an unscored anchor, current is the latest observed score on this page. Deltas use its date. Check the CVE record for possible rejection.',
      );
    if (batch.processedCount === 0)
      notices.push(
        'Batch complete. The batchOffset is at or beyond the normalized unique input count; use an earlier batchOffset to inspect previous entries.',
      );
    else if (!batch.validCves.length)
      notices.push(
        "No requested CVEs were queried because every identifier in this batch has invalid format. Check the identifiers against epss_list_reference with topic='coverage'.",
      );
    else if (!items.length) notices.push(coverageNotice);
    if (batch.deferredCves.length)
      notices.push(
        range
          ? 'Resume deferred CVEs with nextBatchOffset as batchOffset, the original cves, startDate and interval, and range.anchorDate as date.'
          : startDate
            ? 'Resume deferred CVEs with nextBatchOffset as batchOffset. Keep the original cves, startDate and interval, and date if supplied. No snapshot was queried for this batch.'
            : 'Some CVEs were deferred by the per-call workload limit; resume with nextBatchOffset as batchOffset, the original cves and returned score date.',
      );
    return { items, accounting, provenance, notices, range, coverageThrough };
  }

  private async attribute(
    scores: Score[],
    requestedDate: string | undefined,
    ctx: Context,
    signal: AbortSignal,
    anchorDates?: string[],
  ): Promise<{ provenance: Provenance; notices: string[]; coverageThrough: string }> {
    const scoreDates = [...new Set(anchorDates ?? scores.map((score) => score.date))].sort();
    const notices: string[] = [];
    const anchorDate = scoreDates.at(-1);
    const earliest = scores.reduce<string | undefined>(
      (first, score) =>
        score.date !== anchorDate && (!first || score.date < first) ? score.date : first,
      undefined,
    );
    const headers = new Map<string, HeaderMetadata>();
    let anchorSourceUrl: string | undefined;
    let anchorIssue: string | undefined;
    if (anchorDate) {
      type HeaderLookupResult = {
        expectedDate: string;
        header?: HeaderMetadata;
        sourceUrl?: string;
        issue?: string;
        recovery?: string;
      };
      const lookupDated = async (date: string): Promise<HeaderLookupResult> => {
        if (date < firstV2Date) return { expectedDate: date };
        try {
          const header = await this.headers.get(ctx, signal, date);
          if (header.scoreDate === date)
            return { expectedDate: date, header, sourceUrl: modelHeaderUrl(date) };
          return {
            expectedDate: date,
            issue: `The dated CSV header for ${date} does not verify the returned score date.`,
            recovery: metadataRecovery,
          };
        } catch {
          checkSignal(signal);
          return {
            expectedDate: date,
            issue: `Dated CSV header for ${date} could not be verified.`,
            recovery: metadataRecovery,
          };
        }
      };
      const lookupAnchor = async (): Promise<HeaderLookupResult> => {
        if (requestedDate) return lookupDated(anchorDate);
        try {
          const header = await this.headers.get(ctx, signal);
          if (header.scoreDate === anchorDate)
            return { expectedDate: anchorDate, header, sourceUrl: modelHeaderUrl() };
        } catch {
          checkSignal(signal);
          return {
            expectedDate: anchorDate,
            issue: 'Current model-header metadata could not be verified.',
            recovery: datedMetadataRecovery(anchorDate),
          };
        }
        if (anchorDate >= firstV2Date) {
          try {
            const dated = await this.headers.get(ctx, signal, anchorDate);
            if (dated.scoreDate === anchorDate)
              return {
                expectedDate: anchorDate,
                header: dated,
                sourceUrl: modelHeaderUrl(anchorDate),
              };
            return {
              expectedDate: anchorDate,
              issue: `The current CSV header and dated CSV header for ${anchorDate} do not verify the returned score date.`,
              recovery: datedMetadataRecovery(anchorDate),
            };
          } catch {
            checkSignal(signal);
            return {
              expectedDate: anchorDate,
              issue: `The current CSV header does not verify the returned score date, and the dated CSV header for ${anchorDate} could not be verified.`,
              recovery: datedMetadataRecovery(anchorDate),
            };
          }
        }
        return {
          expectedDate: anchorDate,
          issue: 'The current CSV header does not verify the returned score date.',
          recovery: datedMetadataRecovery(anchorDate),
        };
      };
      const lookups: Promise<HeaderLookupResult>[] = [lookupAnchor()];
      if (earliest) lookups.push(lookupDated(earliest));
      const results = await Promise.all(lookups);
      if (anchorDates && earliest) {
        for (const header of this.headers.between(earliest, anchorDate)) {
          headers.set(header.scoreDate, header);
        }
      }
      for (const { expectedDate, header, sourceUrl, issue, recovery } of results) {
        if (header) {
          headers.set(expectedDate, header);
          if (expectedDate === anchorDate) anchorSourceUrl = sourceUrl;
        }
        if (issue) {
          notices.push(`${issue} ${recovery ?? metadataRecovery}`);
          if (expectedDate === anchorDate) anchorIssue = issue;
        }
      }
    }
    const coverageThrough =
      anchorDates &&
      anchorDate &&
      anchorDate > MODEL_SCHEDULE_VERIFIED_AT &&
      headers.has(anchorDate) &&
      [...headers.values()].every((header) => {
        const model = MODEL_TRANSITIONS.findLast((entry) => entry.date <= header.scoreDate);
        return model && 'version' in model && header.modelVersion === model.version;
      })
        ? anchorDate
        : MODEL_SCHEDULE_VERIFIED_AT;
    if (coverageThrough > MODEL_SCHEDULE_VERIFIED_AT)
      notices.push(
        `Model coverage through ${coverageThrough} is inferred from the published schedule and matching anchor header. It assumes no unreported model change and rollback between verified dates.`,
      );
    for (const score of scores) {
      const header = headers.get(score.date);
      if (header) {
        score.modelVersion = header.modelVersion;
        score.modelVersionSource = 'csv_header';
      } else if (
        (requestedDate || (anchorDates && score.date !== anchorDate)) &&
        score.date <= coverageThrough
      ) {
        const model = MODEL_TRANSITIONS.findLast((model) => model.date <= score.date);
        if (model) {
          score.modelVersionSource = 'published_schedule';
          if ('version' in model) score.modelVersion = model.version;
        }
      }
    }
    const matching = anchorDate ? scores.find((score) => score.date === anchorDate) : undefined;
    let modelMetadata: ModelMetadata = {
      status: 'unavailable',
      explanation: scores.length
        ? 'No matching verified CSV header or eligible historical schedule attribution.'
        : 'No returned score dates to attribute.',
    };
    if (matching?.modelVersionSource === 'csv_header')
      modelMetadata = {
        status: 'verified',
        sourceUrl: anchorSourceUrl ?? modelHeaderUrl(requestedDate ? matching.date : undefined),
        scoreDate: matching.date,
        ...(matching.modelVersion ? { modelVersion: matching.modelVersion } : {}),
      };
    else if (matching?.modelVersionSource === 'published_schedule')
      modelMetadata = {
        status: 'inferred',
        sourceUrl: MODEL_SCHEDULE_URL,
        scoreDate: matching.date,
        ...(matching.modelVersion ? { modelVersion: matching.modelVersion } : {}),
        explanation: `Inferred from the published schedule verified ${MODEL_SCHEDULE_VERIFIED_AT}; EPSS v1 has no claimed version string.${anchorIssue ? ` ${anchorIssue}` : ''}`,
      };
    return {
      coverageThrough,
      provenance: {
        source: 'FIRST EPSS',
        apiUrl: API_URL,
        retrievedAt: new Date().toISOString(),
        ...(requestedDate ? { requestedDate } : {}),
        scoreDates,
        modelMetadata,
      },
      notices,
    };
  }
}

let service: EpssService | undefined;
/** Initialize the process-local public lookup service without user-data storage. */
export function initEpssService(): void {
  service = new EpssService();
}
/** Access the initialized service. */
export function getEpssService(): EpssService {
  if (!service) throw new Error('EpssService not initialized; call initEpssService in setup.');
  return service;
}
/** Release the shared API request queue on application shutdown. */
export function disposeEpssService(): void {
  pacer.dispose();
  service = undefined;
}
