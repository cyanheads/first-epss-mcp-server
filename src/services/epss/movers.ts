/**
 * @fileoverview Exact two-date comparison of public FIRST archive rows.
 * @module services/epss/movers
 */
import { setImmediate } from 'node:timers/promises';
import type { Context } from '@cyanheads/mcp-ts-core';
import { withCallDeadline } from './call-deadline.js';
import { checkSignal, localValidationError } from './errors.js';
import { FIRST_SCORE_DATE, normalizeDate, shiftDate } from './normalization.js';
import { decimal, type Snapshot, SnapshotStore } from './snapshot.js';
import { validateYear } from './year.js';

interface Filters {
  date?: string | undefined;
  days: number;
  direction: 'up' | 'down' | 'both';
  limit: number;
  minChange: number;
  offset: number;
  year?: number | undefined;
}

function baseline(date: string, days: number) {
  const earlier = shiftDate(date, -days);
  if (earlier < FIRST_SCORE_DATE)
    throw localValidationError(`The earlier score date ${earlier} precedes FIRST coverage.`, {
      reason: 'invalid_history_range',
      recovery: {
        hint: `Choose a later date or reduce days so the earlier date is on or after ${FIRST_SCORE_DATE}.`,
      },
    });
  return earlier;
}

function scaled(value: string, places: number) {
  return BigInt(
    decimal(value)
      .replaceAll('.', '')
      .padEnd(places + 1, '0'),
  );
}

function score(csv: string, start: number) {
  const row = rowAt(csv, start);
  const comma = row.indexOf(',');
  return comma < 0 ? row : row.slice(0, comma);
}

function rowAt(csv: string, start: number) {
  const end = csv.indexOf('\n', start);
  return csv.slice(start, end < 0 ? undefined : end).trimEnd();
}

function formatChange(delta: bigint, places: number) {
  if (!places) return String(delta);
  const digits = (delta < 0n ? -delta : delta).toString().padStart(places + 1, '0');
  const fraction = digits.slice(1).replace(/0+$/, '');
  return `${delta < 0n ? '-' : ''}${digits[0]}${fraction ? `.${fraction}` : ''}`;
}

function mover(before: string, after: string, places: number) {
  const [cve, earlierEpss, earlierPercentile] = before.split(',');
  const [, laterEpss, laterPercentile] = after.split(',');
  if (!cve || !earlierEpss || !laterEpss) throw new Error('Invalid indexed snapshot row.');
  return {
    cve,
    earlierEpss,
    laterEpss,
    ...(earlierPercentile === undefined ? {} : { earlierPercentile }),
    ...(laterPercentile === undefined ? {} : { laterPercentile }),
    change: formatChange(scaled(laterEpss, places) - scaled(earlierEpss, places), places),
  };
}

async function compare(earlier: Snapshot, later: Snapshot, input: Filters, signal: AbortSignal) {
  const { days, minChange, direction, year, limit, offset } = input;
  const prefix = year === undefined ? '' : `CVE-${year}-`;
  const places = Math.max(earlier.places, later.places, decimal(String(minChange)).length - 2);
  // At this scale integer rounding recovers every published digit, even after binary conversion.
  const scale = places <= 15 ? 10 ** places : undefined;
  const threshold = scale ? Math.round(minChange * scale) : scaled(String(minChange), places);
  const groups = new Map<number | bigint, number[]>();
  let totalCount = 0;
  let comparedCount = 0;
  let addedCount = 0;
  let droppedCount = 0;
  let i = 0;
  let j = 0;
  // Merge in identifier order. Equal magnitudes retain that order, including across pages.
  let iterations = 0;
  while (i < earlier.starts.length || j < later.starts.length) {
    if (++iterations % 16384 === 0) {
      await setImmediate();
      checkSignal(signal, 'snapshot');
    }
    const before = earlier.starts[i];
    const after = later.starts[j];
    const left =
      before === undefined
        ? undefined
        : earlier.csv.slice(before, earlier.csv.indexOf(',', before));
    const right =
      after === undefined ? undefined : later.csv.slice(after, later.csv.indexOf(',', after));
    if (left !== undefined && (right === undefined || left < right)) {
      if (left.startsWith(prefix)) droppedCount++;
      i++;
      continue;
    }
    if (right !== undefined && (left === undefined || right < left)) {
      if (right.startsWith(prefix)) addedCount++;
      j++;
      continue;
    }
    if (before !== undefined && after !== undefined && left?.startsWith(prefix)) {
      comparedCount++;
      const first = score(earlier.csv, before + left.length + 1);
      const second = score(later.csv, after + left.length + 1);
      const delta = scale
        ? Math.round(Number(second) * scale) - Math.round(Number(first) * scale)
        : scaled(second, places) - scaled(first, places);
      const absolute = delta < 0n ? -delta : delta;
      if (
        absolute >= threshold &&
        (direction === 'both' || (direction === 'up' ? delta > 0n : delta < 0n))
      ) {
        const group = groups.get(absolute);
        if (group) group.push(before, after);
        else groups.set(absolute, [before, after]);
        totalCount++;
      }
    }
    i++;
    j++;
  }
  const movers = [];
  let skip = offset;
  for (const [, pairs] of [...groups].sort(([a], [b]) => (a > b ? -1 : a < b ? 1 : 0))) {
    if (skip >= pairs.length / 2) {
      skip -= pairs.length / 2;
      continue;
    }
    for (let k = skip * 2; k < pairs.length && movers.length < limit; k += 2) {
      const before = pairs[k];
      const after = pairs[k + 1];
      if (before === undefined || after === undefined)
        throw new Error('Incomplete comparison pair.');
      movers.push(mover(rowAt(earlier.csv, before), rowAt(later.csv, after), places));
    }
    if (movers.length === limit) break;
    skip = 0;
  }
  const next = offset + movers.length;
  const modelComparison =
    !earlier.modelVersion || !later.modelVersion
      ? ('unknown' as const)
      : earlier.modelVersion === later.modelVersion
        ? ('same' as const)
        : ('different' as const);
  return {
    movers,
    earlierDate: earlier.date,
    date: later.date,
    ...(earlier.modelVersion ? { earlierModelVersion: earlier.modelVersion } : {}),
    ...(later.modelVersion ? { modelVersion: later.modelVersion } : {}),
    modelComparison,
    comparedCount,
    addedCount,
    droppedCount,
    totalCount,
    days,
    minChange,
    direction,
    ...(year === undefined ? {} : { year }),
    limit,
    offset,
    ...(next < totalCount ? { nextOffset: next } : {}),
    attribution: 'FIRST EPSS, generated by Empirical Security.',
  };
}

const snapshots = new SnapshotStore();

/** The deadline covers both files, retries, queueing and the join. */
export function findMovers(input: Filters, ctx: Context) {
  return withCallDeadline(ctx, 'snapshot', async (signal) => {
    if (input.year !== undefined) validateYear(input.year);
    const date = normalizeDate(input.date);
    const start = date ? baseline(date, input.days) : undefined;
    const later = await snapshots.get(date, ctx, signal);
    const earlier = await snapshots.get(start ?? baseline(later.date, input.days), ctx, signal);
    return compare(earlier, later, input, signal);
  });
}
