/**
 * @fileoverview FIRST candidate paging, ranked tie recovery and exact CVE-year filtering.
 * @module services/epss/threshold
 */
import { localValidationError as validationError } from './errors.js';
import { compareScores, normalizeDate, normalizeScore, upstreamShape } from './normalization.js';
import type { Provenance, Score, ThresholdInput, ThresholdResult } from './types.js';
import { validateYear } from './year.js';

function sameScore(a: Score, b: Score): boolean {
  return a.date === b.date && a.epss === b.epss && a.percentile === b.percentile;
}

function readPage(data: unknown[], date: string | undefined, ranked: boolean) {
  const unique = new Map<string, Score>();
  let snapshot = date;
  for (const value of data) {
    const score = normalizeScore(value);
    snapshot ??= score.date;
    if (score.date !== snapshot) upstreamShape();
    const previous = unique.get(score.cve);
    if (previous && (!ranked || !sameScore(previous, score))) upstreamShape();
    unique.set(score.cve, score);
  }
  return unique;
}

/** Keep offsets in FIRST's raw candidate space through deduplication and filtering. */
export async function queryThreshold(
  input: ThresholdInput,
  request: (
    params: URLSearchParams,
    offset: number,
    limit: number,
  ) => Promise<{ data: unknown[]; total: number }>,
  attribute: (
    scores: Score[],
    date: string | undefined,
  ) => Promise<{ provenance: Provenance; notices: string[] }>,
): Promise<ThresholdResult> {
  const { date: suppliedDate, ...otherFilters } = input;
  const date = normalizeDate(suppliedDate);
  if (date && input.addedWithinDays !== undefined)
    throw validationError('addedWithinDays cannot be combined with date.', {
      reason: 'invalid_filter_combination',
      recovery: {
        hint: 'Omit date to filter by addedWithinDays, or remove addedWithinDays and keep another qualifying filter to search a dated snapshot.',
      },
    });
  const limit = input.limit ?? 100;
  const offset = input.offset ?? 0;
  const sort = input.sort ?? 'epss';
  const filters = { ...otherFilters, sort, ...(date ? { date } : {}) };
  const bounds = [
    ['minEpss', 'epss-gt'],
    ['maxEpss', 'epss-lt'],
    ['minPercentile', 'percentile-gt'],
    ['maxPercentile', 'percentile-lt'],
  ] as const;
  const params = new URLSearchParams({
    ...(sort === 'epss' ? { sort: '-epss' } : {}),
    limit: String(limit),
    offset: String(offset),
  });
  let qualifies = false;
  for (const [key, parameter] of bounds) {
    const value = input[key];
    if (value !== undefined) {
      if (!Number.isFinite(value) || value < 0 || value > 1)
        throw validationError('Score bounds must be finite numbers between zero and one.');
      params.set(parameter, String(value));
      qualifies = true;
    }
  }
  if (input.year !== undefined) {
    validateYear(input.year);
    params.set('q', String(input.year));
    qualifies = true;
  }
  if (input.addedWithinDays !== undefined) {
    if (
      !Number.isInteger(input.addedWithinDays) ||
      input.addedWithinDays < 1 ||
      input.addedWithinDays > 100000
    )
      throw validationError('addedWithinDays must be an integer from 1 through 100000.');
    params.set('days', String(input.addedWithinDays));
    qualifies = true;
  }
  if (
    !qualifies ||
    (input.minEpss !== undefined && input.maxEpss !== undefined && input.minEpss > input.maxEpss) ||
    (input.minPercentile !== undefined &&
      input.maxPercentile !== undefined &&
      input.minPercentile > input.maxPercentile)
  )
    throw validationError('Supply a qualifying filter and ordered inclusive bounds.', {
      reason: 'invalid_filter_combination',
      recovery: {
        hint: "Call epss_list_reference with topic='coverage', then call epss_query_threshold with ordered bounds or a year/addition filter.",
      },
    });
  if (
    !Number.isInteger(limit) ||
    limit < 1 ||
    limit > 10000 ||
    !Number.isSafeInteger(offset) ||
    offset < 0
  )
    throw validationError('Use limit 1 through 10000 and a nonnegative integer offset.');
  if (date) params.set('date', date);

  const envelope = await request(params, offset, limit);
  const examinedCount = envelope.data.length;
  const unique = readPage(envelope.data, date, sort === 'epss');
  let candidates = [...unique.values()];
  // A complete ranked set with repeats can be reconstructed in one ID-order request.
  const snapshot = candidates[0]?.date;
  if (
    snapshot &&
    offset === 0 &&
    examinedCount === envelope.total &&
    candidates.length < examinedCount
  ) {
    const retry = new URLSearchParams(params);
    retry.delete('sort');
    if (input.addedWithinDays === undefined) retry.set('date', snapshot);
    const replacement = await request(retry, offset, limit);
    if (replacement.total !== envelope.total || replacement.data.length !== examinedCount)
      upstreamShape();
    const recovered = readPage(replacement.data, snapshot, false);
    for (const score of candidates) {
      const match = recovered.get(score.cve);
      if (!match || !sameScore(match, score)) upstreamShape();
    }
    candidates = [...recovered.values()].sort(compareScores);
  }
  const { provenance, notices } = await attribute(candidates, date);
  const scores = candidates.filter(
    (score) => input.year === undefined || score.cve.startsWith(`CVE-${input.year}-`),
  );
  const nextOffset = offset + examinedCount;
  const hasMore = nextOffset < envelope.total;
  if (sort === 'epss' && (offset > 0 || hasMore))
    notices.push(
      'EPSS ties can repeat or omit CVEs across ranked pages. For exhaustive coverage, restart at offset 0 with sort: "cve".',
    );
  if (!scores.length) {
    if (input.year !== undefined)
      notices.push(
        hasMore
          ? 'No exact-year matches occurred in this candidate page.'
          : `No exact-year matches occurred in this candidate page. Candidate pagination complete. The exact-year total remains unknown.${offset > 0 ? ' Use an earlier offset to inspect previous candidates.' : ''}`,
      );
    else if (envelope.total > 0)
      notices.push(
        'Candidate pagination complete. The offset is at or beyond the candidate total; use an earlier offset to inspect previous candidates.',
      );
    else
      notices.push(
        "No CVEs matched these filters. Call epss_query_threshold with broader bounds or epss_list_reference with topic='coverage'.",
      );
  }
  return {
    scores,
    filters,
    pagination: {
      offset,
      limit,
      examinedCount,
      returnedCount: scores.length,
      candidateTotal: envelope.total,
      total: input.year === undefined ? envelope.total : null,
      totalRelation: input.year === undefined ? 'exact' : 'unknown',
      hasMore,
      ...(hasMore ? { nextOffset } : {}),
    },
    provenance,
    notices,
  };
}
