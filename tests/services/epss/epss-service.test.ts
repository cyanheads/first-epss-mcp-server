/**
 * @fileoverview Network-boundary contracts for the real FIRST EPSS service.
 * @module tests/services/epss/epss-service.test
 */

import { gzipSync } from 'node:zlib';
import { JsonRpcErrorCode } from '@cyanheads/mcp-ts-core/errors';
import { createMockContext } from '@cyanheads/mcp-ts-core/testing';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

const dns = vi.hoisted(() => ({
  lookup: vi.fn(async () => [{ address: '93.184.216.34', family: 4 }]),
  resolve4: vi.fn(async () => ['93.184.216.34']),
  resolve6: vi.fn(async () => []),
}));
vi.mock('node:dns/promises', () => dns);

const date = '2026-10-18';
const realNow = Date.now.bind(Date);
let clockOffset = 0;
const header = `#model_version:v2026.06.15,score_date:${date}T12:03:10Z\ncve,epss,percentile\n`;
const ids = (count: number) => Array.from({ length: count }, (_, i) => `CVE-2026-${1000 + i}`);
const row = (cve = 'CVE-2026-1000', extra: Record<string, unknown> = {}) => ({
  cve,
  epss: '0.1',
  percentile: '0.9',
  date,
  ...extra,
});
type Domain = typeof import('@/services/epss/index.js');
let domain: Domain;
let calls: URL[];
let headerCalls: number;
let api: (url: URL, init?: RequestInit) => Response | Promise<Response>;
let metadata: (init: RequestInit | undefined, url: URL) => Response | Promise<Response>;
function envelope(url: URL, data: unknown[], total = data.length): Response {
  return Response.json({
    status: 'OK',
    'status-code': 200,
    total,
    limit: Number(url.searchParams.get('limit')),
    offset: Number(url.searchParams.get('offset') ?? 0),
    data,
  });
}
beforeEach(async () => {
  vi.resetModules();
  vi.useFakeTimers({ toFake: ['Date'] });
  vi.setSystemTime(new Date(`${date}T15:00:00Z`));
  clockOffset = 0;
  vi.spyOn(Date, 'now').mockImplementation(() => realNow() + clockOffset);
  calls = [];
  headerCalls = 0;
  api = (url) =>
    envelope(
      url,
      (url.searchParams.get('cve') ?? '')
        .split(',')
        .filter(Boolean)
        .map((cve) => row(cve)),
    );
  metadata = () => new Response(header);
  vi.stubGlobal(
    'fetch',
    vi.fn(async (input: string | Request | URL, init?: RequestInit) => {
      const url = new URL(input instanceof Request ? input.url : String(input));
      if (url.origin === 'https://api.first.org' && url.pathname === '/data/v1/epss') {
        calls.push(url);
        return api(url, init);
      }
      if (
        url.origin === 'https://epss.empiricalsecurity.com' &&
        /^\/epss_scores-(?:current|\d{4}-\d{2}-\d{2})\.csv\.gz$/.test(url.pathname)
      ) {
        headerCalls++;
        return metadata(init, url);
      }
      throw new Error(`Unexpected URL: ${url.href}`);
    }),
  );
  domain = await import('@/services/epss/index.js');
});
afterEach(() => {
  domain?.disposeEpssService();
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
  vi.useRealTimers();
});

describe('batch accounting and snapshot contracts', () => {
  it('deduplicates canonical IDs and preserves zero versus absent scores', async () => {
    api = (url) => envelope(url, [row(undefined, { epss: '0', percentile: 0 })]);
    const result = await new domain.EpssService().getScores(
      { cves: [' cve-2026-1000 ', 'CVE-2026-1000', 'bad', 'CVE-2026-1001'] },
      createMockContext(),
    );
    expect(result).toMatchObject({
      requestedCount: 3,
      processedCount: 3,
      duplicateCount: 1,
      scores: [{ epss: 0, percentile: 0, modelVersionSource: 'csv_header' }],
      unscoredCves: [
        { cve: 'BAD', reason: 'invalid_format' },
        { cve: 'CVE-2026-1001', reason: 'not_returned' },
      ],
    });
    expect(calls[0]?.searchParams.get('cve')).toBe('CVE-2026-1000,CVE-2026-1001');
    expect(headerCalls).toBe(1);
  });
  it('raises the upstream limit beyond the default 100', async () => {
    const result = await new domain.EpssService().getScores(
      { cves: ids(130) },
      createMockContext(),
    );
    expect(result.scores).toHaveLength(130);
    expect(calls).toHaveLength(1);
    expect(calls[0]?.searchParams.get('limit')).toBe('130');
  });
  it.each([1999, 2000, 2001])(
    'splits a joined CVE value of length %i strictly below 2000',
    async (length) => {
      const cves = [
        ...Array.from({ length: 15 }, (_, i) => `CVE-2026-${String(i).padStart(119, '0')}`),
        `CVE-2026-${'9'.repeat(length - 1944)}`,
      ];
      expect(cves.join(',')).toHaveLength(length);
      expect(
        (await new domain.EpssService().getScores({ cves }, createMockContext())).scores,
      ).toHaveLength(16);
      expect(calls).toHaveLength(length === 1999 ? 1 : 2);
      for (const url of calls) expect(url.searchParams.get('cve')?.length).toBeLessThan(2000);
    },
  );
  it('caps at 500 and pins subsequent chunks to the first score date', async () => {
    const result = await new domain.EpssService().getScores(
      { cves: [...ids(502), 'cve-2026-1000'] },
      createMockContext(),
    );
    expect(result).toMatchObject({
      requestedCount: 502,
      processedCount: 500,
      duplicateCount: 1,
      deferredCves: ids(502).slice(500),
    });
    expect(result.scores).toHaveLength(500);
    expect(calls[0]?.searchParams.has('date')).toBe(false);
    expect(calls.slice(1).every((url) => url.searchParams.get('date') === date)).toBe(true);
    expect(result.provenance.scoreDates).toEqual([date]);
  });
  it('caps history at 50 without issuing individual lookups', async () => {
    const result = await new domain.EpssService().getTimeseries(
      { cves: ids(52) },
      createMockContext(),
    );
    expect(result.items).toHaveLength(50);
    expect(result.deferredCves).toEqual(ids(52).slice(50));
    expect(result.items.every((item) => item.series.length === 0)).toBe(true);
    expect(calls).toHaveLength(1);
    expect(calls[0]?.searchParams.get('scope')).toBe('time-series');
  });
  it('rejects daily snapshot drift between chunks', async () => {
    api = (url) =>
      envelope(
        url,
        (url.searchParams.get('cve') ?? '')
          .split(',')
          .map((cve) => row(cve, { date: calls.length === 1 ? date : '2026-10-17' })),
      );
    await expect(
      new domain.EpssService().getScores({ cves: ids(160) }, createMockContext()),
    ).rejects.toMatchObject({ data: { reason: 'upstream_shape' } });
    expect(headerCalls).toBe(0);
  });
  it('returns invalid-only inputs with a coverage notice and no network traffic', async () => {
    const result = await new domain.EpssService().getScores({ cves: ['bad'] }, createMockContext());
    expect(result.scores).toEqual([]);
    expect(result.unscoredCves[0]?.reason).toBe('invalid_format');
    expect(result.notices.join(' ')).toContain('No requested CVEs were queried');
    expect(calls).toEqual([]);
    expect(headerCalls).toBe(0);
  });
  it.each([[], [''], ['x'.repeat(129)], ids(5001)].map((cves) => ({ cves })))(
    'rejects invalid input bounds %#',
    async ({ cves }) => {
      await expect(
        new domain.EpssService().getScores({ cves }, createMockContext()),
      ).rejects.toMatchObject({ code: JsonRpcErrorCode.ValidationError });
      expect(calls).toEqual([]);
    },
  );
});

describe('strict upstream parsing', () => {
  it('rejects a history observation naming a different CVE', async () => {
    api = (url) =>
      envelope(url, [
        row(undefined, {
          'time-series': [{ cve: 'CVE-2026-9999', date: '2026-10-17', epss: 0.2, percentile: 0.3 }],
        }),
      ]);
    await expect(
      new domain.EpssService().getTimeseries({ cves: ids(1) }, createMockContext()),
    ).rejects.toMatchObject({ data: { reason: 'upstream_shape' } });
  });
  it('retains sparse early history without inventing observations', async () => {
    api = (url) =>
      envelope(url, [
        row(undefined, {
          date: '2021-04-15',
          'time-series': [{ date: '2021-04-14', epss: '1e-3', percentile: '.2' }],
        }),
      ]);
    const result = await new domain.EpssService().getTimeseries(
      { cves: ids(1), date: '2021-04-15' },
      createMockContext(),
    );
    expect(result.items[0]?.series).toMatchObject([
      { date: '2021-04-14', epss: 0.001, percentile: 0.2 },
    ]);
    expect(result.items[0]?.series).toHaveLength(1);
  });
  it.each(['', ' ', 'NaN', 'Infinity', '0x1', null, undefined, false, -0.1, 1.1])(
    'rejects invalid required probability %j without retry',
    async (epss) => {
      api = (url) => envelope(url, [row(undefined, { epss })]);
      await expect(
        new domain.EpssService().getScores({ cves: ids(1) }, createMockContext()),
      ).rejects.toMatchObject({
        code: JsonRpcErrorCode.SerializationError,
        data: { reason: 'upstream_shape' },
      });
      expect(calls).toHaveLength(1);
    },
  );
  it.each([
    { percentile: undefined },
    { date: '2026-02-30' },
    { date: '2026-10-19' },
    { cve: 'CVE-2026-9999' },
  ])('rejects invalid or unexpected score fields %j', async (extra) => {
    api = (url) => envelope(url, [row(undefined, extra)]);
    await expect(
      new domain.EpssService().getScores({ cves: ids(1) }, createMockContext()),
    ).rejects.toMatchObject({ data: { reason: 'upstream_shape' } });
    expect(calls).toHaveLength(1);
  });
  it.each([
    'duplicate',
    'truncated',
    'empty_before_total',
    'wrong_offset',
    'wrong_limit',
    'bad_status',
  ])('rejects envelope inconsistency %s', async (kind) => {
    api = (url) => {
      if (kind === 'duplicate') return envelope(url, [row(), row()]);
      if (kind === 'truncated') return envelope(url, [row()], 2);
      if (kind === 'empty_before_total') return envelope(url, [], 1);
      return Response.json({
        status: kind === 'bad_status' ? 'ERROR' : 'OK',
        'status-code': 200,
        data: [row()],
        total: 1,
        offset: kind === 'wrong_offset' ? 1 : 0,
        limit: kind === 'wrong_limit' ? 99 : 2,
      });
    };
    await expect(
      new domain.EpssService().getScores({ cves: ids(2) }, createMockContext()),
    ).rejects.toMatchObject({ data: { reason: 'upstream_shape' } });
    expect(calls).toHaveLength(1);
  });
  it('normalizes all 30 preceding observations and sorts shuffled dates', async () => {
    const series = Array.from({ length: 30 }, (_, i) => ({
      date: domain.shiftDate(date, -i - 1),
      epss: String(i / 100),
      percentile: '0.2',
    }));
    api = (url) => envelope(url, [row(undefined, { 'time-series': series })]);
    const result = await new domain.EpssService().getTimeseries(
      { cves: ids(1) },
      createMockContext(),
    );
    expect(result.items[0]?.series).toHaveLength(30);
    expect(result.items[0]?.series[0]).toMatchObject({
      cve: ids(1)[0],
      date: '2026-09-18',
      epss: 0.29,
    });
    expect(result.items[0]?.series.at(-1)?.date).toBe('2026-10-17');
  });
  it('filters older valid observations when 30 samples span more than 30 calendar days', async () => {
    const series = Array.from({ length: 32 }, (_, i) => i + 1)
      .filter((days) => days !== 1 && days !== 20)
      .map((days) => ({
        date: domain.shiftDate(date, -days),
        epss: String(days / 100),
        percentile: '0.2',
      }));
    expect(series).toHaveLength(30);
    api = (url) => envelope(url, [row(undefined, { 'time-series': series })]);
    const result = await new domain.EpssService().getTimeseries(
      { cves: ids(1) },
      createMockContext(),
    );
    expect(result.items[0]?.series).toHaveLength(28);
    expect(result.items[0]?.series[0]?.date).toBe('2026-09-18');
    expect(result.items[0]?.series.at(-1)?.date).toBe('2026-10-16');
    expect(result.items[0]?.series.map((score) => score.date)).not.toContain('2026-09-28');
  });
  it.each([
    null,
    [{ date, epss: 0.2, percentile: 0.3 }],
    [
      { date: '2026-09-17', epss: 0.2, percentile: 0.3 },
      { date: '2026-09-17', epss: 0.4, percentile: 0.3 },
    ],
    [{ date: '2026-09-17', epss: '', percentile: 0.3 }],
    [
      { date: '2026-10-17', epss: 0.2, percentile: 0.3 },
      { date: '2026-10-17', epss: 0.4, percentile: 0.3 },
    ],
    [{ date: '2026-10-17', epss: '', percentile: 0.3 }],
  ])('rejects contradictory history %#', async (series) => {
    api = (url) => envelope(url, [row(undefined, { 'time-series': series })]);
    await expect(
      new domain.EpssService().getTimeseries({ cves: ids(1) }, createMockContext()),
    ).rejects.toMatchObject({ data: { reason: 'upstream_shape' } });
    expect(calls).toHaveLength(1);
  });
});

describe('candidate paging', () => {
  it('continues in candidate space through an empty exact-year page', async () => {
    api = (url) =>
      envelope(
        url,
        Number(url.searchParams.get('offset')) === 0
          ? [row('CVE-2025-2021'), row('CVE-2024-2021')]
          : [row('CVE-2021-1000')],
        3,
      );
    const service = new domain.EpssService();
    const first = await service.queryThreshold({ year: 2021, limit: 2 }, createMockContext());
    expect(first.scores).toEqual([]);
    expect(first.pagination).toMatchObject({
      examinedCount: 2,
      returnedCount: 0,
      total: null,
      totalRelation: 'unknown',
      candidateTotal: 3,
      nextOffset: 2,
      hasMore: true,
    });
    expect(first.provenance.scoreDates).toEqual([date]);
    const second = await service.queryThreshold(
      {
        year: 2021,
        limit: 2,
        offset: first.pagination.nextOffset!,
        date: first.provenance.scoreDates[0]!,
      },
      createMockContext(),
    );
    expect(second.scores[0]?.cve).toBe('CVE-2021-1000');
    expect(second.pagination).toMatchObject({
      total: null,
      totalRelation: 'unknown',
      hasMore: false,
    });
    expect(calls[1]?.searchParams.get('date')).toBe(date);
    expect(calls[1]?.searchParams.get('offset')).toBe('2');
  });
  it.each([{ addedWithinDays: 3 }, { date: '2025-01-01' }])(
    'maps inclusive bounds with recency or a date: %j',
    async (filter) => {
      api = (url) => envelope(url, [row(undefined, { date: '2025-01-01' })]);
      const result = await new domain.EpssService().queryThreshold(
        {
          minEpss: 0.1,
          maxEpss: 0.1,
          minPercentile: 0,
          maxPercentile: 1,
          ...filter,
          limit: 1,
        },
        createMockContext(),
      );
      expect(Object.fromEntries(calls[0]?.searchParams ?? [])).toEqual({
        'epss-gt': '0.1',
        'epss-lt': '0.1',
        'percentile-gt': '0',
        'percentile-lt': '1',
        ...(filter.addedWithinDays ? { days: '3' } : { date: '2025-01-01' }),
        sort: '-epss',
        limit: '1',
        offset: '0',
      });
      expect(result.pagination).toMatchObject({ total: 1, totalRelation: 'exact', hasMore: false });
      expect(result.provenance.scoreDates).toEqual(['2025-01-01']);
      expect(result.provenance.modelMetadata.status).toBe(
        filter.addedWithinDays ? 'unavailable' : 'inferred',
      );
    },
  );
  it.each([{}, { minEpss: 0.8, maxEpss: 0.2 }, { minPercentile: 0.8, maxPercentile: 0.2 }])(
    'rejects invalid combinations %j',
    async (input) => {
      await expect(
        new domain.EpssService().queryThreshold(input, createMockContext()),
      ).rejects.toMatchObject({
        code: JsonRpcErrorCode.ValidationError,
        data: {
          reason: 'invalid_filter_combination',
          recovery: {
            hint: "Call epss_list_reference with topic='coverage', then call epss_query_threshold with ordered bounds or a year/addition filter.",
          },
        },
      });
      expect(calls).toEqual([]);
    },
  );
  it('returns exhausted offsets without invented dates or continuation', async () => {
    api = (url) => envelope(url, [], 2);
    const result = await new domain.EpssService().queryThreshold(
      { minEpss: 0, offset: 9 },
      createMockContext(),
    );
    expect(result.pagination).toMatchObject({
      offset: 9,
      examinedCount: 0,
      hasMore: false,
      total: 2,
    });
    expect(result.pagination.nextOffset).toBeUndefined();
    expect(result.provenance.scoreDates).toEqual([]);
    expect(headerCalls).toBe(0);
  });
});

describe('transport failures and cancellation', () => {
  it('bounds a dense multi-year walk at forty actual requests', async () => {
    vi.useFakeTimers();
    vi.setSystemTime(new Date(`${date}T15:00:00Z`));
    api = (url) => {
      const day = url.searchParams.get('date')!;
      return envelope(url, [
        row(undefined, {
          date: day,
          'time-series': Array.from({ length: 30 }, (_, i) =>
            row(undefined, { date: domain.shiftDate(day, -1 - i) }),
          ),
        }),
      ]);
    };
    metadata = (_init, url) =>
      new Response(
        `#model_version:v2026.06.15,score_date:${url.pathname.slice(13, 23)}T12:00:00Z\n`,
      );
    const operation = new domain.EpssService().getTimeseries(
      { cves: ids(1), date, startDate: '2021-04-14' },
      createMockContext(),
    );
    await vi.advanceTimersByTimeAsync(15000);
    const result = await operation;
    expect(calls).toHaveLength(40);
    expect(headerCalls).toBe(2);
    expect(result.items[0]?.series).toHaveLength(1239);
    expect(result.range?.previousAnchorDate).toBe('2023-05-27');
    expect(result.notices).toContainEqual(expect.stringContaining('Partial history'));
  });
  it('charges retries and chunks to one history budget and resumes at the last singleton', async () => {
    vi.useFakeTimers();
    vi.setSystemTime(new Date(`${date}T15:00:00Z`));
    const cves = Array.from({ length: 50 }, (_, i) => `CVE-2026-${String(i).padStart(51, '0')}`);
    api = (url) =>
      calls.length === 1 ? new Response('temporary', { status: 503 }) : envelope(url, []);
    const operation = new domain.EpssService().getTimeseries(
      { cves, date, startDate: '2026-09-29' },
      createMockContext(),
    );
    await vi.advanceTimersByTimeAsync(15000);
    const result = await operation;
    expect(calls).toHaveLength(39);
    expect(calls[0]?.href).toBe(calls[1]?.href);
    expect(result.range).toMatchObject({
      coveredFrom: '2026-09-30',
      previousAnchorDate: '2026-09-29',
    });
    expect(result.unscoredCves).toHaveLength(50);
    expect(headerCalls).toBe(0);
  });
  it('stops the range walk when cancelled during the second request', async () => {
    const controller = new AbortController();
    api = (url) => {
      if (calls.length === 2) controller.abort();
      return envelope(url, []);
    };
    await expect(
      new domain.EpssService().getTimeseries(
        { cves: ids(1), date, startDate: '2026-09-01' },
        createMockContext({ signal: controller.signal }),
      ),
    ).rejects.toMatchObject({ code: JsonRpcErrorCode.RequestCancelled });
    expect(calls).toHaveLength(2);
    expect(headerCalls).toBe(0);
  });
  it('stops a slow multi-chunk workload at the whole-call deadline', async () => {
    vi.useFakeTimers();
    vi.setSystemTime(new Date(`${date}T15:00:00Z`));
    api = (url, init) =>
      new Promise<Response>((resolve, reject) => {
        const timer = setTimeout(
          () =>
            resolve(
              envelope(
                url,
                (url.searchParams.get('cve') ?? '').split(',').map((cve) => row(cve)),
              ),
            ),
          9000,
        );
        init?.signal?.addEventListener(
          'abort',
          () => {
            clearTimeout(timer);
            reject(init.signal?.reason);
          },
          { once: true },
        );
      });
    const cves = Array.from({ length: 500 }, (_, i) => `CVE-2026-${String(i).padStart(60, '0')}`);
    const operation = new domain.EpssService().getScores({ cves }, createMockContext());
    const rejected = expect(operation).rejects.toMatchObject({
      code: JsonRpcErrorCode.Timeout,
      data: { retryable: false },
    });
    await vi.advanceTimersByTimeAsync(45000);
    await rejected;
    const attempts = calls.length;
    await vi.advanceTimersByTimeAsync(20000);
    expect(calls).toHaveLength(attempts);
    expect(attempts).toBe(5);
    expect(headerCalls).toBe(0);
  });

  it('times out a hanging attempt and never proceeds to later chunks', async () => {
    vi.useFakeTimers();
    vi.setSystemTime(new Date(`${date}T15:00:00Z`));
    api = (_url, init) =>
      new Promise<Response>((_resolve, reject) => {
        init?.signal?.addEventListener('abort', () => reject(init.signal?.reason), { once: true });
      });
    const operation = new domain.EpssService().getScores({ cves: ids(160) }, createMockContext());
    const rejected = expect(operation).rejects.toMatchObject({ code: JsonRpcErrorCode.Timeout });
    await vi.advanceTimersByTimeAsync(45000);
    await rejected;
    expect(calls.length).toBeLessThanOrEqual(3);
    expect(
      calls.every((url) => url.searchParams.get('cve') === calls[0]?.searchParams.get('cve')),
    ).toBe(true);
    expect(headerCalls).toBe(0);
  });
  it('does not retry ordinary HTTP errors or leak upstream bodies/headers', async () => {
    api = () =>
      new Response('<html>SECRET_BODY</html>', {
        status: 422,
        headers: { 'x-secret': 'SECRET_HEADER' },
      });
    const error = await new domain.EpssService()
      .getScores({ cves: ids(1) }, createMockContext())
      .catch((error: unknown) => error);
    expect(error).toMatchObject({ data: { status: 422, endpoint: 'scores' } });
    expect(JSON.stringify(error)).not.toContain('SECRET');
    expect(calls).toHaveLength(1);
  });
  it.each([429, 503, 'html'] as const)(
    'retries transient %s without inventing missing scores',
    async (status) => {
      api = (url) =>
        calls.length === 1
          ? new Response('<html>unavailable</html>', {
              status: status === 'html' ? 200 : status,
              headers: { 'retry-after': '0' },
            })
          : envelope(url, [row()]);
      const result = await new domain.EpssService().getScores(
        { cves: ids(1) },
        createMockContext(),
      );
      expect(calls).toHaveLength(2);
      expect(result.scores).toHaveLength(1);
      expect(result.unscoredCves).toEqual([]);
    },
  );
  it('does not fetch on prior cancellation or expose caller abort text', async () => {
    const controller = new AbortController();
    controller.abort('SECRET_REASON');
    const error = await new domain.EpssService()
      .getScores({ cves: ids(160) }, createMockContext({ signal: controller.signal }))
      .catch((error: unknown) => error);
    expect(error).toMatchObject({ code: JsonRpcErrorCode.RequestCancelled });
    expect(JSON.stringify(error)).not.toContain('SECRET_REASON');
    expect(calls).toEqual([]);
  });
  it('does not continue pending chunks after caller cancellation', async () => {
    const controller = new AbortController();
    api = (url) => {
      controller.abort();
      return envelope(url, [row()]);
    };
    await expect(
      new domain.EpssService().getScores(
        { cves: ids(160) },
        createMockContext({ signal: controller.signal }),
      ),
    ).rejects.toMatchObject({ code: JsonRpcErrorCode.RequestCancelled });
    expect(calls).toHaveLength(1);
    expect(headerCalls).toBe(0);
  });
});

describe('bounded model metadata', () => {
  it('keeps scores usable when genuinely incomplete gzip metadata cannot verify them', async () => {
    metadata = () => new Response(gzipSync(header).subarray(0, 10));
    const result = await new domain.EpssService().getScores({ cves: ids(1) }, createMockContext());
    expect(result.scores).toMatchObject([{ modelVersionSource: 'unavailable' }]);
    expect(result.provenance.modelMetadata.status).toBe('unavailable');
    expect(result.notices).toEqual([expect.stringContaining('could not be verified')]);
  });
  it.each([8192, 100000])(
    'reads a valid gzip prefix with %i-byte transport chunks',
    async (size) => {
      const bytes = gzipSync(header + 'x'.repeat(96000), { level: 0 });
      const cancel = vi.fn();
      let offset = 0;
      metadata = () =>
        new Response(
          new ReadableStream({
            pull(controller) {
              const end = offset === 0 ? 1 : offset + size;
              controller.enqueue(bytes.subarray(offset, end));
              offset = end;
              if (offset >= bytes.length) controller.close();
            },
            cancel,
          }),
        );
      await expect(
        new domain.ModelHeaderCache().get(createMockContext(), new AbortController().signal),
      ).resolves.toEqual({ scoreDate: date, modelVersion: 'v2026.06.15' });
      if (size < bytes.length) {
        expect(offset).toBeLessThan(bytes.length);
        expect(cancel).toHaveBeenCalled();
      }
    },
  );
  it('fails at the exact compressed limit before a stalled reader can delay it', async () => {
    const bytes = new Uint8Array(65536).fill(65);
    // A gzip member with a filename field that still has no terminator at the byte limit.
    bytes.set([31, 139, 8, 8, 0, 0, 0, 0, 0, 255]);
    const cancel = vi.fn();
    metadata = () =>
      new Response(
        new ReadableStream({
          start(controller) {
            controller.enqueue(bytes);
          },
          cancel,
        }),
      );
    await expect(
      new domain.ModelHeaderCache().get(createMockContext(), new AbortController().signal),
    ).rejects.toThrow('Model-header compressed-byte budget exceeded.');
    expect(cancel).toHaveBeenCalled();
  });
  it('rejects a private DNS answer even when another resolver returns a public address', async () => {
    dns.lookup.mockResolvedValueOnce([{ address: '127.0.0.1', family: 4 }]);
    dns.resolve4.mockResolvedValueOnce(['93.184.216.34']);
    await expect(
      new domain.ModelHeaderCache().get(createMockContext(), new AbortController().signal),
    ).rejects.toThrow(/not public/);
    expect(headerCalls).toBe(0);
  });
  it('does not attribute a stale header to a latest score', async () => {
    metadata = () => new Response(header.replace(date, '2026-10-17'));
    const result = await new domain.EpssService().getScores({ cves: ids(1) }, createMockContext());
    expect(result.scores[0]?.modelVersionSource).toBe('unavailable');
    expect(result.provenance.modelMetadata.status).toBe('unavailable');
    expect(result.notices.join(' ')).toContain('do not verify');
    expect(result.notices.join(' ')).toContain('retry with date=2026-10-18.');
  });
  it('follows a same-allowlist redirect through real status handling', async () => {
    metadata = () =>
      headerCalls === 1
        ? new Response(null, { status: 302, headers: { location: '/epss_scores-current.csv.gz' } })
        : new Response(header);
    await expect(
      new domain.ModelHeaderCache().get(createMockContext(), new AbortController().signal),
    ).resolves.toMatchObject({ scoreDate: date });
    expect(headerCalls).toBe(2);
  });
  it('follows the current CSV redirect to its official dated filename', async () => {
    metadata = () =>
      headerCalls === 1
        ? new Response(null, { status: 302, headers: { location: `epss_scores-${date}.csv.gz` } })
        : new Response(gzipSync(header));
    await expect(
      new domain.ModelHeaderCache().get(createMockContext(), new AbortController().signal),
    ).resolves.toEqual({ scoreDate: date, modelVersion: 'v2026.06.15' });
    expect(headerCalls).toBe(2);
  });
  it.each([
    'http://epss.empiricalsecurity.com/epss_scores-2026-10-18.csv.gz',
    'https://test@epss.empiricalsecurity.com/epss_scores-2026-10-18.csv.gz',
    '/epss_scores-2026-10-18.csv.gz?download=1',
    '/unrelated.csv.gz',
    '/epss_scores-2026-10-18.csv',
  ])('rejects unrelated or unsafe dated redirect %s', async (location) => {
    metadata = () => new Response(null, { status: 302, headers: { location } });
    await expect(
      new domain.ModelHeaderCache().get(createMockContext(), new AbortController().signal),
    ).rejects.toThrow(/redirect/);
    expect(headerCalls).toBe(1);
  });
  it('rejects an external redirect before another fetch', async () => {
    metadata = () =>
      new Response(null, { status: 302, headers: { location: 'https://example.com/private' } });
    await expect(
      new domain.ModelHeaderCache().get(createMockContext(), new AbortController().signal),
    ).rejects.toThrow(/redirect/);
    expect(headerCalls).toBe(1);
  });
  it('cancels malformed gzip sources when decoding fails', async () => {
    const cancel = vi.fn();
    metadata = () =>
      new Response(
        new ReadableStream<Uint8Array>({
          start(controller) {
            controller.enqueue(new Uint8Array([31, 139, 0, 0, 0, 0, 0, 0, 0, 0]));
          },
          cancel,
        }),
      );
    await expect(
      new domain.ModelHeaderCache().get(createMockContext(), new AbortController().signal),
    ).rejects.toThrow();
    expect(cancel).toHaveBeenCalled();
  });
  it('degrades only the five-second metadata budget while preserving scores', async () => {
    vi.useFakeTimers();
    vi.setSystemTime(new Date(`${date}T15:00:00Z`));
    metadata = (init) =>
      new Promise<Response>((_resolve, reject) => {
        init?.signal?.addEventListener('abort', () => reject(init.signal?.reason), { once: true });
      });
    const operation = new domain.EpssService().getScores({ cves: ids(1) }, createMockContext());
    await vi.advanceTimersByTimeAsync(5100);
    const result = await operation;
    expect(result.scores).toHaveLength(1);
    expect(result.provenance.modelMetadata.status).toBe('unavailable');
    expect(result.notices.join(' ')).toContain('could not be verified');
  });
  it('fails caller cancellation during metadata instead of degrading to success', async () => {
    const controller = new AbortController();
    metadata = (init) =>
      new Promise<Response>((_resolve, reject) => {
        init?.signal?.addEventListener('abort', () => reject(init.signal?.reason), { once: true });
        controller.abort();
      });
    await expect(
      new domain.EpssService().getScores(
        { cves: ids(1) },
        createMockContext({ signal: controller.signal }),
      ),
    ).rejects.toMatchObject({ code: JsonRpcErrorCode.RequestCancelled });
  });
  it('reads gzip and timestamp dates, coalesces and expires the 15-minute cache', async () => {
    metadata = () => new Response(gzipSync(header));
    const cache = new domain.ModelHeaderCache();
    const ctx = createMockContext();
    const signal = new AbortController().signal;
    const expected = { scoreDate: date, modelVersion: 'v2026.06.15' };
    await expect(Promise.all([cache.get(ctx, signal), cache.get(ctx, signal)])).resolves.toEqual([
      expected,
      expected,
    ]);
    await expect(cache.get(ctx, signal)).resolves.toEqual(expected);
    expect(headerCalls).toBe(1);
    clockOffset = 900000;
    await expect(cache.get(ctx, signal)).resolves.toEqual(expected);
    expect(headerCalls).toBe(2);
  });
  it('coalesces dated entries independently and evicts the oldest verified header at capacity', async () => {
    metadata = (_init, url) => new Response(header.replace(date, url.pathname.slice(13, 23)));
    const cache = new domain.ModelHeaderCache();
    const signal = new AbortController().signal;
    const ctx = createMockContext();
    const start = '2026-08-01';
    const next = '2026-08-02';
    const results = await Promise.all([
      cache.get(ctx, signal, start),
      cache.get(ctx, signal, next),
      cache.get(ctx, signal, start),
    ]);
    expect(results.map((item) => item.scoreDate)).toEqual([start, next, start]);
    expect(headerCalls).toBe(2);
    for (let i = 2; i <= 65; i++) {
      await cache.get(ctx, signal, domain.shiftDate(start, i));
    }
    expect(headerCalls).toBe(66);
    await cache.get(ctx, signal, domain.shiftDate(start, 65));
    expect(headerCalls).toBe(66);
    await cache.get(ctx, signal, start);
    expect(headerCalls).toBe(67);
  });
  it('keeps a mismatched dated header out of the cache and preserves eligible fallback', async () => {
    const requested = '2026-10-17';
    api = (url) => envelope(url, [row(undefined, { date: requested })]);
    const service = new domain.EpssService();
    const input = { cves: ids(1), date: requested };
    const ctx = createMockContext();
    const fallback = await service.getScores(input, ctx);
    expect(fallback.scores).toMatchObject([
      { date: requested, modelVersionSource: 'published_schedule' },
    ]);
    expect(fallback.provenance.modelMetadata.status).toBe('inferred');
    expect(fallback.notices).toEqual([expect.stringContaining('does not verify')]);
    metadata = () => new Response(header.replace(date, requested));
    const verified = await service.getScores(input, ctx);
    expect(verified.provenance.modelMetadata).toMatchObject({
      status: 'verified',
      sourceUrl: `https://epss.empiricalsecurity.com/epss_scores-${requested}.csv.gz`,
    });
    expect(headerCalls).toBe(2);
    expect(verified.notices).toEqual([]);
  });
  it.each([
    '#model_version:v2026.06.15,score_date:2026-02-30\n',
    '#score_date:2026-10-18\n',
    '#model_version:unknown,score_date:2026-10-18\n',
    '#model_version:v2026.06.15,score_date:2026-10-18',
  ])('rejects malformed/incomplete metadata %#', async (text) => {
    metadata = () => new Response(text);
    await expect(
      new domain.ModelHeaderCache().get(createMockContext(), new AbortController().signal),
    ).rejects.toThrow();
  });
  it.each(['compressed', 'decompressed'] as const)(
    'bounds %s bytes and cancels the source',
    async (kind) => {
      const cancel = vi.fn();
      const bytes = kind === 'compressed' ? new Uint8Array(65537) : gzipSync('x'.repeat(16385));
      metadata = () =>
        new Response(
          new ReadableStream<Uint8Array>({
            start(controller) {
              controller.enqueue(bytes);
            },
            cancel,
          }),
        );
      await expect(
        new domain.ModelHeaderCache().get(createMockContext(), new AbortController().signal),
      ).rejects.toThrow(/budget exceeded/);
      expect(cancel).toHaveBeenCalled();
    },
  );
  it('cancels after the header without consuming the dataset', async () => {
    const cancel = vi.fn();
    metadata = () =>
      new Response(
        new ReadableStream<Uint8Array>({
          start(controller) {
            controller.enqueue(new TextEncoder().encode(header));
          },
          cancel,
        }),
      );
    await expect(
      new domain.ModelHeaderCache().get(createMockContext(), new AbortController().signal),
    ).resolves.toMatchObject({ scoreDate: date });
    expect(cancel).toHaveBeenCalled();
  });
  it('isolates cancellation of one shared-cache waiter', async () => {
    let complete: (value: Response) => void = () => {};
    metadata = () =>
      new Promise<Response>((resolve) => {
        complete = resolve;
      });
    const cache = new domain.ModelHeaderCache();
    const controller = new AbortController();
    const first = cache.get(createMockContext(), controller.signal);
    const second = cache.get(createMockContext(), new AbortController().signal);
    const rejected = expect(first).rejects.toMatchObject({
      code: JsonRpcErrorCode.RequestCancelled,
    });
    await vi.waitFor(() => expect(headerCalls).toBe(1));
    controller.abort();
    await rejected;
    complete(new Response(header));
    await expect(second).resolves.toMatchObject({ scoreDate: date });
    expect(headerCalls).toBe(1);
  });
  it('degrades header failure to an explicit metadata notice', async () => {
    metadata = () => new Response('unavailable', { status: 503 });
    const result = await new domain.EpssService().getScores({ cves: ids(1) }, createMockContext());
    expect(result.scores).toHaveLength(1);
    expect(result.scores[0]?.modelVersionSource).toBe('unavailable');
    expect(result.provenance.modelMetadata.status).toBe('unavailable');
    expect(result.notices.join(' ')).toContain('could not be verified');
  });
  it('does not invent a version string or fetch a header for EPSS v1 dates', async () => {
    // Live-captured EPSS v1 CSV shape: no #model_version comment line.
    metadata = () =>
      new Response('cve,epss,percentile\nCVE-2021-30807,0.00786,0.5296325919810104\n');
    for (const v1Date of ['2021-04-14', '2021-12-01', '2022-02-03']) {
      api = (url) =>
        envelope(url, [
          {
            cve: 'CVE-2021-41773',
            epss: '0.929500000',
            percentile: '0.999780690',
            date: v1Date,
          },
        ]);
      const result = await new domain.EpssService().getScores(
        { cves: ['CVE-2021-41773'], date: v1Date },
        createMockContext(),
      );
      expect(result.provenance.modelMetadata).toMatchObject({
        status: 'inferred',
        scoreDate: v1Date,
      });
      expect(result.provenance.modelMetadata.explanation).not.toContain('could not be verified');
      expect(result.scores[0]?.modelVersionSource).toBe('published_schedule');
      expect(result.scores[0]?.modelVersion).toBeUndefined();
      expect(result.provenance.modelMetadata.modelVersion).toBeUndefined();
      expect(result.notices).toEqual([]);
    }
    expect(headerCalls).toBe(0);
  });

  it('fetches the dated CSV header on the first v2 date (2022-02-04) and skips v1 earliest in timeseries', async () => {
    // Live-captured first v2 header and 2022-02-20 timeseries crossing into v1 (2022-01-21).
    const requestedUrls: string[] = [];
    metadata = (_init, url) => {
      requestedUrls.push(url.pathname);
      if (url.pathname === '/epss_scores-2022-02-04.csv.gz')
        return new Response(
          '#model_version:v2022.01.01,score_date:2022-02-04T00:00:00+0000\ncve,epss,percentile\n',
        );
      if (url.pathname === '/epss_scores-2022-02-20.csv.gz')
        return new Response(
          '#model_version:v2022.01.01,score_date:2022-02-20T00:00:00+0000\ncve,epss,percentile\n',
        );
      throw new Error(`Unexpected header fetch: ${url.pathname}`);
    };
    const service = new domain.EpssService();
    api = (url) => envelope(url, [row('CVE-2021-44228', { date: '2022-02-04' })]);
    const v2Day = await service.getScores(
      { cves: ['CVE-2021-44228'], date: '2022-02-04' },
      createMockContext(),
    );
    expect(v2Day.provenance.modelMetadata).toMatchObject({
      status: 'verified',
      modelVersion: 'v2022.01.01',
      scoreDate: '2022-02-04',
      sourceUrl: 'https://epss.empiricalsecurity.com/epss_scores-2022-02-04.csv.gz',
    });
    expect(v2Day.notices).toEqual([]);

    api = (url) =>
      envelope(url, [
        {
          cve: 'CVE-2021-44228',
          epss: '0.944020000',
          percentile: '0.999440000',
          date: '2022-02-20',
          'time-series': [
            { epss: '0.944020000', percentile: '0.999440000', date: '2022-02-19' },
            { epss: '0.960000000', percentile: '0.999500000', date: '2022-01-21' },
          ],
        },
      ]);
    const ts = await service.getTimeseries(
      { cves: ['CVE-2021-44228'], date: '2022-02-20' },
      createMockContext(),
    );
    expect(ts.provenance.modelMetadata).toMatchObject({
      status: 'verified',
      modelVersion: 'v2022.01.01',
      scoreDate: '2022-02-20',
    });
    expect(ts.items[0]?.series[0]).toMatchObject({
      date: '2022-01-21',
      modelVersionSource: 'published_schedule',
    });
    expect(ts.items[0]?.series[0]?.modelVersion).toBeUndefined();
    expect(ts.notices).toEqual([]);
    expect(requestedUrls).toEqual([
      '/epss_scores-2022-02-04.csv.gz',
      '/epss_scores-2022-02-20.csv.gz',
    ]);
  });

  it('falls back to the dated CSV when current CSV is ahead of latest API scores and caches both', async () => {
    vi.setSystemTime(new Date('2026-12-04T15:00:00Z'));
    const requestedUrls: string[] = [];
    api = (url) =>
      envelope(url, [
        {
          cve: 'CVE-2021-44228',
          epss: '0.999990000',
          percentile: '1.000000000',
          date: '2026-12-03',
        },
      ]);
    // Live-captured 2026-12-03 dated header with current redirecting ahead to 2026-12-04.
    metadata = (_init, url) => {
      requestedUrls.push(url.pathname);
      if (url.pathname === '/epss_scores-current.csv.gz')
        return new Response(null, {
          status: 302,
          headers: { location: 'epss_scores-2026-12-04.csv.gz' },
        });
      if (url.pathname === '/epss_scores-2026-12-04.csv.gz')
        return new Response(
          '#model_version:v2026.06.15,score_date:2026-12-04T12:00:22Z\ncve,epss,percentile\n',
        );
      if (url.pathname === '/epss_scores-2026-12-03.csv.gz')
        return new Response(
          '#model_version:v2026.06.15,score_date:2026-12-03T12:00:22Z\ncve,epss,percentile\n',
        );
      throw new Error(`Unexpected header fetch: ${url.pathname}`);
    };
    const service = new domain.EpssService();
    const first = await service.getScores({ cves: ['CVE-2021-44228'] }, createMockContext());
    expect(first.scores[0]).toMatchObject({
      cve: 'CVE-2021-44228',
      date: '2026-12-03',
      modelVersion: 'v2026.06.15',
      modelVersionSource: 'csv_header',
    });
    expect(first.provenance.modelMetadata).toEqual({
      status: 'verified',
      sourceUrl: 'https://epss.empiricalsecurity.com/epss_scores-2026-12-03.csv.gz',
      scoreDate: '2026-12-03',
      modelVersion: 'v2026.06.15',
    });
    expect(first.notices).toEqual([]);
    expect(requestedUrls).toEqual([
      '/epss_scores-current.csv.gz',
      '/epss_scores-2026-12-04.csv.gz',
      '/epss_scores-2026-12-03.csv.gz',
    ]);

    // Second call during the same lag window reuses both cached headers with zero extra header fetches.
    const second = await service.getScores({ cves: ['CVE-2021-44228'] }, createMockContext());
    expect(second.provenance.modelMetadata).toEqual(first.provenance.modelMetadata);
    expect(second.notices).toEqual([]);
    expect(requestedUrls).toHaveLength(3);
  });

  it('names the returned score date in the recovery hint when implicit latest cannot verify via current or dated CSV', async () => {
    vi.setSystemTime(new Date('2026-12-04T15:00:00Z'));
    api = (url) => envelope(url, [row('CVE-2021-44228', { date: '2026-12-03' })]);
    metadata = (_init, url) => {
      if (url.pathname === '/epss_scores-current.csv.gz')
        return new Response(
          '#model_version:v2026.06.15,score_date:2026-12-04T12:00:22Z\ncve,epss,percentile\n',
        );
      return new Response('unavailable', { status: 503 });
    };
    const result = await new domain.EpssService().getScores(
      { cves: ['CVE-2021-44228'] },
      createMockContext(),
    );
    expect(result.scores[0]?.modelVersionSource).toBe('unavailable');
    expect(result.provenance.modelMetadata.status).toBe('unavailable');
    expect(result.notices).toEqual([expect.stringContaining('retry with date=2026-12-03.')]);
    expect(result.notices.join(' ')).not.toContain('retry the same lookup later');
  });

  it('does not attempt a second dated CSV fetch when the current CSV lookup itself fails', async () => {
    const requestedUrls: string[] = [];
    metadata = (_init, url) => {
      requestedUrls.push(url.pathname);
      return new Response('unavailable', { status: 503 });
    };
    const result = await new domain.EpssService().getScores({ cves: ids(1) }, createMockContext());
    expect(result.provenance.modelMetadata.status).toBe('unavailable');
    expect(requestedUrls).toEqual(['/epss_scores-current.csv.gz']);
    expect(result.notices).toEqual([expect.stringContaining(`retry with date=${date}.`)]);
  });

  it('skips dated CSV fallback when an implicit latest lookup returns a pre-v2 score date', async () => {
    const requestedUrls: string[] = [];
    api = (url) => envelope(url, [row('CVE-2021-41773', { date: '2022-02-03' })]);
    metadata = (_init, url) => {
      requestedUrls.push(url.pathname);
      return new Response(header);
    };
    const result = await new domain.EpssService().getScores(
      { cves: ['CVE-2021-41773'] },
      createMockContext(),
    );
    expect(result.provenance.modelMetadata.status).toBe('unavailable');
    expect(requestedUrls).toEqual(['/epss_scores-current.csv.gz']);
    expect(result.notices).toEqual([expect.stringContaining('retry with date=2022-02-03.')]);
  });
});
