/**
 * @fileoverview Validated FIRST lookup windows and bounded calendar traversal.
 * @module services/epss/lookup-batch
 */
import { McpError } from '@cyanheads/mcp-ts-core/errors';
import { localValidationError } from './errors.js';
import { chunkCves, normalizeScore, record, shiftDate, upstreamShape } from './normalization.js';
import type { HistoryInput, HistoryRange, RawTimeseriesItem, Score } from './types.js';

/** Shared by every chunk and retry within a range lookup. */
export interface RequestBudget {
  remaining: number;
  reserved: number;
}
type Request = (
  params: URLSearchParams,
  limit: number,
  budget?: RequestBudget,
) => Promise<{ data: unknown[]; total: number }>;

function validateRange(start: string, anchor: string) {
  if (start >= anchor)
    throw localValidationError(`startDate must precede the anchor date ${anchor}.`, {
      reason: 'invalid_history_range',
      recovery: {
        hint: 'Use startDate before the returned anchor date, or omit startDate for one window.',
      },
    });
}

function preceding(raw: Record<string, unknown>, current: Score): Score[] {
  const samples = raw['time-series'];
  if (samples === undefined) return [];
  if (!Array.isArray(samples)) upstreamShape();
  const dates = new Set<string>();
  const floor = shiftDate(current.date, -30);
  const series: Score[] = [];
  for (const sample of samples) {
    const observation = normalizeScore(sample, current.cve);
    if (observation.date >= current.date || dates.has(observation.date)) upstreamShape();
    dates.add(observation.date);
    if (observation.date >= floor) series.push(observation);
  }
  return series.sort((a, b) => a.date.localeCompare(b.date));
}

async function snapshot(
  chunks: string[][],
  date: string | undefined,
  history: boolean,
  request: Request,
  budget?: RequestBudget,
) {
  let pinnedDate = date;
  const items = new Map<string, RawTimeseriesItem>();
  for (const [index, chunk] of chunks.entries()) {
    const params = new URLSearchParams({ cve: chunk.join(','), limit: String(chunk.length) });
    if (pinnedDate) params.set('date', pinnedDate);
    if (history) params.set('scope', 'time-series');
    if (budget) budget.reserved = chunks.length - index - 1;
    const envelope = await request(params, chunk.length, budget);
    if (envelope.total !== envelope.data.length) upstreamShape();
    for (const value of envelope.data) {
      const raw = record(value);
      const current = normalizeScore(raw);
      if (!chunk.includes(current.cve) || items.has(current.cve)) upstreamShape();
      if (pinnedDate && current.date !== pinnedDate) upstreamShape();
      pinnedDate ??= current.date;
      items.set(current.cve, { current, series: history ? preceding(raw, current) : [] });
    }
  }
  return { items, pinnedDate };
}

/** The normal lookup takes one snapshot. Only a supplied start date enables traversal. */
export async function lookupBatch(
  cves: string[],
  date: string | undefined,
  history: boolean,
  request: Request,
  startDate?: string,
  interval: HistoryInput['interval'] = 'day',
): Promise<{ items: RawTimeseriesItem[]; pinnedDate: string | undefined; range?: HistoryRange }> {
  if (date && startDate) validateRange(startDate, date);
  const budget = startDate ? { remaining: 40, reserved: 0 } : undefined;
  const first = await snapshot(chunkCves(cves), date, history, request, budget);
  const items = first.items;
  if (!startDate || !budget || !cves.length)
    return { items: [...items.values()], pinnedDate: first.pinnedDate };
  let anchorDate = first.pinnedDate;
  if (!anchorDate) {
    // An empty implicit lookup carries no date. Pin the public snapshot, never the local clock.
    const latest = await request(new URLSearchParams({ limit: '1' }), 1, budget);
    anchorDate = normalizeScore(latest.data[0]).date;
  }
  validateRange(startDate, anchorDate);
  // Omitted identifiers have no series. Probe the day before while other CVEs retain their 31-day stride.
  const next = new Map(cves.map((cve) => [cve, shiftDate(anchorDate, items.has(cve) ? -31 : -1)]));
  let cursor = anchorDate;
  while (true) {
    cursor = [...next.values()].reduce((latest, day) =>
      day.localeCompare(latest) > 0 ? day : latest,
    );
    if (cursor < startDate) break;
    const pending = cves.filter((cve) => next.get(cve) === cursor);
    const chunks = chunkCves(pending);
    if (budget.remaining < chunks.length) break;
    let page: Map<string, RawTimeseriesItem>;
    try {
      page = (await snapshot(chunks, cursor, true, request, budget)).items;
    } catch (error) {
      if (!(error instanceof McpError && error.data?.reason === 'snapshot_unavailable'))
        throw error;
      page = new Map();
    }
    for (const cve of pending) {
      const item = page.get(cve);
      next.set(cve, shiftDate(cursor, item ? -31 : -1));
      if (!item) continue;
      const existing = items.get(cve);
      if (existing) existing.series.push(...item.series, item.current);
      else items.set(cve, item);
    }
  }
  // Keep a single resumable page boundary, even when a sparse CVE advances more slowly.
  const partial = cursor >= startDate;
  const coveredFrom = partial ? shiftDate(cursor, 1) : startDate;
  for (const item of items.values()) {
    item.series = item.series
      .filter((row) => row.date >= coveredFrom)
      .sort((a, b) => a.date.localeCompare(b.date));
  }
  return {
    items: [...items.values()],
    pinnedDate: anchorDate,
    range: {
      startDate,
      anchorDate,
      coveredFrom,
      interval,
      ...(partial ? { previousAnchorDate: cursor } : {}),
    },
  };
}
