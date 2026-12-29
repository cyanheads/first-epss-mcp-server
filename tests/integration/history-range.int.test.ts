/**
 * @fileoverview EPSS history ranges and schedule inference over the real request path.
 * @module tests/integration/history-range.int.test
 */
import { runToolContract } from '@cyanheads/mcp-ts-core/testing';
import { afterAll, afterEach, beforeEach, expect, it, vi } from 'vitest';
import { epssGetTimeseries as history } from '@/mcp-server/tools/definitions/epss-get-timeseries.tool.js';
import { disposeEpssService, initEpssService, shiftDate } from '@/services/epss/index.js';

vi.mock('node:dns/promises', () => ({
  lookup: async () => [{ address: '93.184.216.34', family: 4 }],
  resolve4: async () => ['93.184.216.34'],
  resolve6: async () => [],
}));
const cve = 'CVE-2024-21762';
const other = 'CVE-2023-5129';
const date = '2026-12-28';
let calls: URL[];
let headers: string[];
let api: (url: URL, day: string) => Response;
let version: (day: string) => string;
let currentHeaderDate: string;
function score(day: string, id = cve) {
  return { date: day, cve: id, epss: day === '2026-12-21' ? '0.9' : '0.1', percentile: '0.4' };
}
function daily(day: string, id = cve) {
  return {
    ...score(day, id),
    'time-series': Array.from({ length: 30 }, (_, i) => score(shiftDate(day, -i - 1), id)),
  };
}
function envelope(url: URL, data: unknown[]) {
  return Response.json({
    status: 'OK',
    'status-code': 200,
    total: data.length,
    data,
    offset: 0,
    limit: Number(url.searchParams.get('limit')),
  });
}
const realNow = Date.now.bind(Date);
// The request pacer survives service reinitialization. Its clock must never move backward.
let clockOffsetMs = Date.parse('2026-12-29T00:00:00Z') - realNow();
beforeEach(() => {
  initEpssService();
  vi.useFakeTimers({ toFake: ['Date'] });
  vi.setSystemTime(new Date('2026-12-29T12:00:00Z'));
  vi.spyOn(Date, 'now').mockImplementation(() => realNow() + clockOffsetMs);
  calls = [];
  headers = [];
  currentHeaderDate = date;
  api = (url, day) => envelope(url, [daily(day)]);
  version = () => 'v2026.06.15';
  vi.stubGlobal('fetch', async (input: Request | string | URL) => {
    const url = new URL(input instanceof Request ? input.url : String(input));
    if (url.origin === 'https://epss.empiricalsecurity.com') {
      const day =
        url.pathname === '/epss_scores-current.csv.gz'
          ? currentHeaderDate
          : url.pathname.slice(13, 23);
      headers.push(day);
      return new Response(`#model_version:${version(day)},score_date:${day}T12:00:00Z\n`);
    }
    if (url.origin !== 'https://api.first.org') throw new Error('Unexpected request');
    calls.push(url);
    return api(url, url.searchParams.get('date') ?? date);
  });
});
afterEach(() => {
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
  vi.useRealTimers();
});
afterAll(() => disposeEpssService());
async function lookup(input: Record<string, unknown>) {
  const result = await runToolContract(history, { cves: [cve], ...input });
  const text = result.content.flatMap((b) => (b.type === 'text' ? [b.text] : [])).join('\n');
  expect(result.isError, text).not.toBe(true);
  return {
    value: history.output.parse(result.structuredContent),
    text,
    raw: result.structuredContent,
  };
}
it('keeps the default single window separate from its anchor and continuation', async () => {
  const { value, text } = await lookup({});
  expect(value.items[0]).toMatchObject({
    current: { date },
    requestedWindow: { startDate: '2026-11-28', endDate: '2026-12-27' },
    previousAnchorDate: '2026-11-27',
    delta7d: -0.8,
  });
  expect(value.items[0]?.series).toHaveLength(30);
  expect(text).toContain('Previous anchor date: 2026-11-27');
  expect(calls).toHaveLength(1);
  expect(headers.sort()).toEqual(['2026-11-28', date]);
});
it.each([{}, { date }])(
  'extends only inferred history through a matching v5 anchor %#',
  async (input) => {
    const { value, text, raw } = await lookup(input);
    const item = value.items[0];
    expect(item?.modelBoundaryCoverageThrough).toBe(date);
    expect(item?.modelBoundaryCoverageIncomplete).toBeUndefined();
    expect(item?.series[1]).toMatchObject({
      modelVersionSource: 'published_schedule',
      modelVersion: 'v2026.06.15',
    });
    expect(raw).toMatchObject({ notice: expect.stringContaining('rollback') });
    expect(text).toContain('rollback');
    expect(text).toContain('published_schedule');
  },
);
it('uses a matching dated fallback when latest trails the current CSV', async () => {
  currentHeaderDate = '2026-12-29';
  const { value, text } = await lookup({});
  expect(value.provenance.modelMetadata.sourceUrl).toContain('epss_scores-2026-12-28.csv.gz');
  expect(value.items[0]?.modelBoundaryCoverageThrough).toBe(date);
  expect(text).toContain('rollback');
});
it.each(['v2026.12.25', 'invalid'])(
  'does not infer from an unknown or unusable header %s',
  async (versionText) => {
    version = () => versionText;
    const { value, text } = await lookup({ date });
    expect(value.items[0]?.modelBoundaryCoverageIncomplete).toBe(true);
    expect(value.items[0]?.series[1]?.modelVersionSource).toBe('unavailable');
    expect(text).not.toContain('rollback');
  },
);
it('preserves uncertainty when a verified earlier header contradicts the schedule', async () => {
  version = (day) => (day === date ? 'v2026.06.15' : 'v2026.11.19');
  const { value, text } = await lookup({ date });
  expect(value.items[0]).toMatchObject({
    modelBoundaryCoverageThrough: '2026-10-18',
    modelBoundaryCoverageIncomplete: true,
    modelBoundaryEvidence: { earlierVersion: 'v2026.11.19' },
  });
  expect(value.items[0]?.series[1]?.modelVersionSource).toBe('unavailable');
  expect(text).toContain('Boundary coverage is incomplete');
});
it.each(['day', 'month'])(
  'respects a cached intervening model across %s histories',
  async (interval) => {
    const interim = '2026-12-21';
    version = (day) => (day === interim ? 'v2026.12.21' : 'v2026.06.15');
    await lookup({ date: interim });
    const { value, text } = await lookup({ date, startDate: '2026-12-01', interval });
    const item = value.items[0]!;
    expect(item.modelBoundaryCoverageThrough).toBe('2026-10-18');
    expect(item.modelBoundaryCoverageIncomplete).toBe(true);
    expect(item.modelBoundaryEvidence).toMatchObject({
      earlierDate: interim,
      earlierVersion: 'v2026.12.21',
      laterDate: date,
    });
    expect(item.deltaComparisons[0]?.crossesModelBoundary).toBe(true);
    if (interval === 'day')
      expect(item.series.find((row) => row.date === interim)).toMatchObject({
        modelVersionSource: 'csv_header',
        modelVersion: 'v2026.12.21',
      });
    expect(text).toContain('v2026.12.21');
    expect(headers).toHaveLength(4);
  },
);

it('ignores unrelated and expired model evidence', async () => {
  version = (day) => (day === '2026-12-21' ? 'v2026.12.21' : 'v2026.06.15');
  await lookup({ date: '2026-12-21' });
  expect(
    (await lookup({ date, startDate: '2026-12-23' })).value.items[0]?.modelBoundaryCoverageThrough,
  ).toBe(date);
  clockOffsetMs += 901_000;
  const item = (await lookup({ date })).value.items[0]!;
  expect(item.modelBoundaryCoverageThrough).toBe(date);
  expect(item.series.find((row) => row.date === '2026-12-21')?.modelVersionSource).toBe(
    'published_schedule',
  );
});

it('samples across three windows after calculating daily comparisons and peaks', async () => {
  const { value, text } = await lookup({ date, startDate: '2026-10-15', interval: 'month' });
  expect(calls.map((x) => x.searchParams.get('date'))).toEqual([date, '2026-11-27', '2026-10-27']);
  expect(headers.sort()).toEqual(['2026-10-15', date]);
  expect(value).toMatchObject({
    range: { anchorDate: date, coveredFrom: '2026-10-15', interval: 'month' },
  });
  expect(value.items[0]).toMatchObject({
    observedWindow: { observationCount: 74 },
    delta7d: -0.8,
    delta30d: 0,
    peak: { dates: ['2026-12-21'] },
  });
  expect(value.items[0]?.series.map((s) => s.date)).toEqual([
    '2026-10-31',
    '2026-11-30',
    '2026-12-27',
  ]);
  expect(text).toContain('2026-12-21');
  expect(text).toContain('month');
});
it('seeks only omitted CVEs and keeps their actual latest score separate', async () => {
  api = (url, day) => envelope(url, day === date ? [daily(day)] : [daily(day, other)]);
  const { value, text } = await lookup({
    cves: [cve, other],
    date,
    startDate: '2026-12-22',
    interval: 'week',
  });
  expect(calls.map((url) => url.searchParams.get('cve'))).toEqual([`${cve},${other}`, other]);
  const item = value.items.find((x) => x.current.cve === other);
  expect(item).toMatchObject({
    current: { date: '2026-12-27' },
    anchorUnscored: true,
    series: [{ date: '2026-12-26' }],
    unavailableDeltas: [7, 30],
  });
  expect(value.unscoredCves).toEqual([]);
  expect(value.provenance.scoreDates).toEqual(['2026-12-27', date]);
  expect(text).toContain('Requested anchor unscored');
  expect(text).toContain('2026-12-27');
});
it('resolves an omitted latest anchor even when the whole submission is absent', async () => {
  api = (url, day) => envelope(url, url.searchParams.has('cve') ? [] : [score(day, other)]);
  const { value, text } = await lookup({ startDate: '2026-12-26' });
  expect(calls).toHaveLength(4);
  expect(headers).toEqual([]);
  expect(value.range).toEqual({
    interval: 'day',
    anchorDate: date,
    coveredFrom: '2026-12-26',
    startDate: '2026-12-26',
  });
  expect(value.items).toEqual([]);
  expect(value.unscoredCves[0]?.guidance).toContain('latest snapshot');
  expect(text).toContain('2026-12-26');
});
it('skips classified internal missing days and preserves the gap and ties', async () => {
  api = (url, day) =>
    day === '2026-11-27' || day === '2026-11-26'
      ? Response.json({ 'status-code': 422, message: ['listNoResults'] }, { status: 422 })
      : envelope(url, [{ ...daily(day), epss: '0.9' }]);
  const { value, text } = await lookup({ date, startDate: '2026-11-23' });
  expect(calls).toHaveLength(4);
  expect(value.items[0]?.missingDates).toEqual(['2026-11-26', '2026-11-27']);
  expect(value.items[0]?.peak.dates).toEqual(['2026-11-25', '2026-12-21', date]);
  expect(text).toContain('Missing dates: 2026-11-26, 2026-11-27');
  const error = await runToolContract(history, {
    date: '2026-11-27',
    startDate: '2026-11-23',
    cves: [cve],
  });
  expect(error.structuredContent).toMatchObject({
    error: { data: { reason: 'snapshot_unavailable' } },
  });
  expect(calls).toHaveLength(5);
});
it('preserves unrelated HTTP failures inside a range without exposing the body', async () => {
  api = (url, day) =>
    day === date
      ? envelope(url, [daily(day)])
      : Response.json({ 'status-code': 422, message: ['private'] }, { status: 422 });
  const result = await runToolContract(history, { date, startDate: '2026-11-20', cves: [cve] });
  expect(result.isError).toBe(true);
  expect(JSON.stringify(result)).not.toContain('private');
  expect(calls).toHaveLength(2);
});
it('rejects reversed ranges before fetching or after resolving latest', async () => {
  for (const input of [{ date, startDate: '2026-12-29' }, { startDate: date }]) {
    const result = await runToolContract(history, { ...input, cves: [cve] });
    expect(result.structuredContent).toMatchObject({
      error: {
        data: {
          reason: 'invalid_history_range',
          recovery: { hint: expect.stringContaining('Use startDate before') },
        },
      },
    });
    expect(JSON.stringify(result.content)).toContain('invalid_history_range');
  }
  expect(calls).toHaveLength(1);
  expect(headers).toEqual([]);
});
it('ignores an interval without a start and accepts blank form fields', async () => {
  const { raw, text } = await lookup({ interval: 'month', startDate: '' });
  expect(text).toContain('interval was ignored');
  expect(raw).toMatchObject({ notice: expect.stringContaining('interval was ignored') });
  expect((await lookup({ interval: '', startDate: '', date: '' })).value.range).toBeUndefined();
});
it('keeps CVE continuation independent and does no work past the last batch', async () => {
  const cves = [...Array.from({ length: 49 }, (_, i) => `bad${i}`), cve, other];
  const input = { cves, date, startDate: '2026-12-26' };
  const { value, text } = await lookup(input);
  expect(value.nextBatchOffset).toBe(50);
  expect(text).toContain('batchOffset=50');
  expect(text).toContain('date=2026-12-28');
  const end = await lookup({ ...input, batchOffset: 51 });
  expect(end.value.processedCount).toBe(0);
  expect(end.text).toContain('Batch complete');
  expect(calls).toHaveLength(1);
});
it.each([{}, { date }])(
  'keeps the original range when an invalid-only batch defers valid IDs %#',
  async (anchor) => {
    const cves = [...Array.from({ length: 50 }, (_, i) => `bad-${i}`), cve];
    const input = { ...anchor, cves, startDate: '2026-12-10', interval: 'week' };
    const { value, text, raw } = await lookup(input);
    expect(calls).toEqual([]);
    expect(headers).toEqual([]);
    expect(value.nextBatchOffset).toBe(50);
    expect(value.range).toBeUndefined();
    expect(raw).toMatchObject({ notice: expect.stringContaining('startDate and interval') });
    expect(text).toContain('batchOffset=50');
    expect(text).toContain('startDate and interval');
    expect(text).not.toContain('returned by EPSS');
    const resumed = await lookup({ ...input, batchOffset: value.nextBatchOffset });
    expect(resumed.value.range).toMatchObject({
      anchorDate: date,
      startDate: '2026-12-10',
      interval: 'week',
    });
    expect(resumed.value.items[0]?.current.cve).toBe(cve);
  },
);

it('returns a resumable empty range at the request cap and handles a singleton tail', async () => {
  api = (url) => envelope(url, []);
  vi.useFakeTimers();
  vi.setSystemTime(new Date('2026-12-29T12:00:00Z'));
  const page = lookup({ date, startDate: '2026-11-18' });
  await vi.advanceTimersByTimeAsync(15000);
  const { value, text } = await page;
  expect(calls).toHaveLength(40);
  expect(value.range).toMatchObject({
    coveredFrom: '2026-11-19',
    previousAnchorDate: '2026-11-18',
  });
  expect(value.items).toEqual([]);
  expect(text).toContain('omitting startDate and interval');
  expect(text).toContain('Partial history');
});
