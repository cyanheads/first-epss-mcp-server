/**
 * @fileoverview Ranked threshold pages and live CVE identifier year boundaries.
 * @module tests/integration/threshold.int.test
 */
import { JsonRpcErrorCode } from '@cyanheads/mcp-ts-core/errors';
import { createMockContext, runToolContract } from '@cyanheads/mcp-ts-core/testing';
import { afterAll, afterEach, beforeEach, expect, it, vi } from 'vitest';
import { epssQueryThreshold } from '@/mcp-server/tools/definitions/epss-query-threshold.tool.js';
import { disposeEpssService, getEpssService, initEpssService } from '@/services/epss/index.js';

vi.mock('node:dns/promises', () => ({
  lookup: async () => [{ address: '93.184.216.34', family: 4 }],
  resolve4: async () => ['93.184.216.34'],
  resolve6: async () => [],
}));

const date = '2026-12-26';
const a = { cve: 'CVE-2027-20601', date, epss: '0.0043', percentile: '0.38702' };
const b = { ...a, cve: 'CVE-2025-2027', epss: '0.0021' };
const c = { ...a, cve: 'CVE-2027-20602' };
const calls: URLSearchParams[] = [];
const pages: { data: unknown[]; total: number }[] = [];
const realNow = Date.now.bind(Date);

beforeEach(() => {
  initEpssService();
  vi.useFakeTimers({ toFake: ['Date'] });
  vi.setSystemTime(new Date('2026-12-31T23:59:59Z'));
  vi.spyOn(Date, 'now').mockImplementation(realNow);
  vi.stubGlobal('fetch', async (input: Request | URL | string) => {
    const url = new URL(input instanceof Request ? input.url : input);
    if (url.origin === 'https://epss.empiricalsecurity.com')
      return new Response(`#model_version:v2026.06.15,score_date:${date}T12:00:00Z\n`);
    if (url.origin !== 'https://api.first.org') throw new Error('Unexpected origin');
    const params = url.searchParams;
    calls.push(params);
    return Response.json({
      status: 'OK',
      'status-code': 200,
      offset: Number(params.get('offset')),
      limit: Number(params.get('limit')),
      ...pages.shift(),
    });
  });
});
afterEach(() => {
  calls.length = 0;
  pages.length = 0;
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
  vi.useRealTimers();
});
afterAll(() => disposeEpssService());

async function query(input: Record<string, unknown>) {
  const result = await runToolContract(epssQueryThreshold, input);
  const text = result.content
    .flatMap((block) => (block.type === 'text' ? [block.text] : []))
    .join('\n');
  return { body: result.structuredContent, text };
}

it('rejects mixed snapshots before attributing or filtering candidates', async () => {
  pages.push({ data: [a, { ...b, date: '2026-12-25' }], total: 2 });
  expect((await query({ minEpss: 0 })).body).toMatchObject({
    error: { data: { reason: 'upstream_shape' } },
  });
  expect(calls).toHaveLength(1);
});

it('checks the CVE year against the live clock independently of the score date', async () => {
  for (const year of [1998, 2025.5]) {
    expect((await query({ year })).body).toMatchObject({
      error: { data: { reason: 'invalid_arguments' } },
    });
  }
  const future = await query({ year: 2028 });
  expect(future.body).toMatchObject({
    error: {
      data: {
        reason: 'invalid_year',
        retryable: false,
        recovery: { hint: expect.stringContaining('1999 through 2027') },
      },
    },
  });
  expect(future.text).toContain('1999 through 2027');
  expect(future.text).toContain('invalid_year');
  expect(calls).toHaveLength(0);
  pages.push({ data: [a, b], total: 2 }, { data: [], total: 0 });
  const first = await query({ year: 2027, date });
  expect(first.body).toMatchObject({
    scores: [{ cve: a.cve }],
    pagination: { total: null, examinedCount: 2 },
  });
  expect(first.text).toContain(a.cve);
  expect(first.text).not.toContain(b.cve);
  vi.setSystemTime(new Date('2027-01-01T00:00:00Z'));
  expect((await query({ year: 2028 })).body).toMatchObject({ scores: [] });
  expect(calls.map((p) => p.get('q'))).toEqual(['2027', '2028']);
});

it('counts raw rows even when repeats and wrong-year records hide matches', async () => {
  pages.push({ data: [a, a, b], total: 5 }, { data: [b, b], total: 5 }, { data: [], total: 5 });
  const input = { year: 2027, limit: 3, addedWithinDays: 3 };
  const first = await query(input);
  expect(first.body).toMatchObject({
    filters: { sort: 'epss' },
    scores: [{ cve: a.cve }],
    pagination: { returnedCount: 1, examinedCount: 3, nextOffset: 3, total: null },
  });
  expect(first.text).toContain('sort: epss');
  expect(first.text).toContain('sort=epss');
  expect(first.text).toContain('omit date');
  expect(first.text).toContain('nextOffset: 3');
  for (const offset of [3, 7]) {
    const last = await query({ ...input, offset });
    expect(last.body).toMatchObject({
      scores: [],
      pagination: { hasMore: false },
      notice: expect.stringContaining('sort: "cve"'),
    });
    expect(last.text).toContain('sort: "cve"');
  }
  expect(calls).toHaveLength(3);
  for (const params of calls) {
    expect(params.get('sort')).toBe('-epss');
    expect(params.has('order')).toBe(false);
    expect(params.has('date')).toBe(false);
  }
});

it.each([true, false])('recovers a complete repeated set once, recency %s', async (recent) => {
  pages.push({ data: [c, c, b], total: 3 }, { data: [b, c, a], total: 3 });
  const result = await query(recent ? { addedWithinDays: 1 } : { minEpss: 0 });
  expect(result.body).toMatchObject({
    scores: [{ cve: a.cve }, { cve: c.cve }, { cve: b.cve }],
    pagination: { returnedCount: 3, examinedCount: 3, hasMore: false },
  });
  expect(result.text).toContain(a.cve);
  expect(result.text).not.toContain('EPSS ties');
  expect(result.text.indexOf(a.cve)).toBeLessThan(result.text.indexOf(c.cve));
  expect(result.text.indexOf(c.cve)).toBeLessThan(result.text.indexOf(b.cve));
  expect(calls.map((p) => p.get('sort'))).toEqual(['-epss', null]);
  expect(calls[1]?.get('date')).toBe(recent ? null : date);
  expect(calls[1]?.get('days')).toBe(recent ? '1' : null);
});

it('honors cancellation during recovery without leaking the reason or retrying', async () => {
  const controller = new AbortController();
  const respond = globalThis.fetch;
  pages.push({ data: [a, a], total: 2 });
  vi.stubGlobal('fetch', async (input: string, init: RequestInit) => {
    if (calls.length === 0) return respond(input, init);
    calls.push(new URL(input).searchParams);
    controller.abort('private reason');
    throw init.signal?.reason;
  });
  const error = await getEpssService()
    .queryThreshold({ minEpss: 0 }, createMockContext({ signal: controller.signal }))
    .catch((cause: unknown) => cause);
  expect(error).toMatchObject({
    code: JsonRpcErrorCode.RequestCancelled,
    data: { retryable: false },
  });
  expect(JSON.stringify(error)).not.toContain('private reason');
  expect(calls.map((p) => p.get('sort'))).toEqual(['-epss', null]);
});

it('retains ID order, the applied cap and date continuation without ranking notices', async () => {
  pages.push({ data: [b, a], total: 10001 });
  const result = await query({ sort: 'cve', minEpss: 0, limit: 10001 });
  expect(result.body).toMatchObject({
    filters: { sort: 'cve', limit: 10000 },
    scores: [{ cve: b.cve }, { cve: a.cve }],
  });
  expect(result.text).toContain('sort=cve');
  expect(result.text).toContain('date=2026-12-26');
  expect(result.text).not.toContain('ties');
  expect(calls[0]?.has('order')).toBe(false);
  expect(calls[0]?.has('sort')).toBe(false);
});

it.each([
  { data: [a, a], total: 2 },
  { data: [a], total: 2 },
  { data: [a, c], total: 3 },
  { data: [c, b], total: 2 },
  { data: [{ ...a, percentile: 0 }, b], total: 2 },
  { data: [a, { ...c, date: '2026-12-25' }], total: 2 },
])('rejects inconsistent ID-order replacements %#', async (page) => {
  pages.push({ data: [a, a], total: 2 }, page);
  const result = await query({ minEpss: 0 });
  expect(result.body).toMatchObject({ error: { data: { reason: 'upstream_shape' } } });
  expect(result.text).toContain('upstream_shape');
  expect(calls).toHaveLength(2);
});

it.each(['cve', 'epss'])('never recovers invalid %s duplicates', async (sort) => {
  pages.push({ data: [a, sort === 'epss' ? { ...a, epss: '0.2' } : a], total: 2 });
  expect((await query({ minEpss: 0, sort })).body).toMatchObject({
    error: { data: { reason: 'upstream_shape' } },
  });
  expect(calls).toHaveLength(1);
});

it('requires a qualifying filter and valid sort before fetching', async () => {
  expect((await query({ sort: 'cve' })).body).toMatchObject({
    error: { data: { reason: 'invalid_filter_combination' } },
  });
  expect((await query({ sort: 'other', year: 2025 })).body).toMatchObject({
    error: { data: { reason: 'invalid_arguments' } },
  });
  expect(calls).toHaveLength(0);
});
