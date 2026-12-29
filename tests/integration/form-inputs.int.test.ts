/**
 * @fileoverview Form submissions through the framework's read-only argument repair.
 * @module tests/integration/form-inputs.int.test
 */
import { runToolContract } from '@cyanheads/mcp-ts-core/testing';
import { afterAll, afterEach, beforeEach, expect, it, vi } from 'vitest';
import {
  epssGetScores,
  epssGetTimeseries,
  epssListReference,
  epssPrioritizeCves,
  epssQueryThreshold,
} from '@/mcp-server/tools/definitions/index.js';
import { disposeEpssService, initEpssService } from '@/services/epss/index.js';

const realNow = Date.now.bind(Date);
beforeEach(() => {
  initEpssService();
  vi.useFakeTimers({ toFake: ['Date'] });
  vi.setSystemTime(new Date('2026-10-18T15:00:00Z'));
  vi.spyOn(Date, 'now').mockImplementation(realNow);
  vi.stubGlobal(
    'fetch',
    vi.fn(async (input: string) => {
      const url = new URL(input);
      if (url.origin !== 'https://api.first.org') throw new Error('Unexpected request');
      return Response.json({
        status: 'OK',
        'status-code': 200,
        data: [],
        total: 0,
        offset: 0,
        limit: Number(url.searchParams.get('limit')),
      });
    }),
  );
});
afterEach(() => {
  vi.restoreAllMocks();
  vi.useRealTimers();
  vi.unstubAllGlobals();
});
afterAll(() => disposeEpssService());

// Form values arrive before schema parsing and can fall outside the advertised type.
async function submit(
  definition: Parameters<typeof runToolContract>[0],
  input: Record<string, unknown>,
) {
  return runToolContract(definition, input);
}

it('defaults an omitted topic to all four topics and still rejects unknown ones', async () => {
  const all = await submit(epssListReference, {});
  expect(epssListReference.output.parse(all.structuredContent).topics.map((t) => t.topic)).toEqual([
    'interpretation',
    'models',
    'coverage',
    'prioritization',
  ]);
  const unknown = await submit(epssListReference, { topic: 'bad' });
  expect(unknown.isError).toBe(true);
  expect(unknown.content).toContainEqual(
    expect.objectContaining({ text: expect.stringContaining('interpretation') }),
  );
  expect((await submit(epssPrioritizeCves, { cves: [{ cve: '' }] })).isError).toBe(true);
  const empty = await submit(epssQueryThreshold, { year: '', minEpss: '', sort: '' });
  expect(empty.structuredContent).toMatchObject({
    error: { data: { reason: 'invalid_filter_combination' } },
  });
  expect(fetch).not.toHaveBeenCalled();
});

it.each([
  [epssListReference, { topic: '' }, {}],
  [epssGetScores, { cves: ['bad'], batchOffset: '', date: '' }, { cves: ['bad'] }],
  [
    epssGetTimeseries,
    { cves: ['bad'], batchOffset: '', date: '', startDate: '', interval: '' },
    { cves: ['bad'] },
  ],
  [
    epssQueryThreshold,
    {
      minEpss: 0.9,
      maxEpss: '',
      minPercentile: '',
      maxPercentile: '',
      year: '',
      addedWithinDays: '',
      date: '',
      limit: '',
      offset: '',
      sort: '',
    },
    { minEpss: 0.9 },
  ],
  [epssQueryThreshold, { minEpss: '', year: 2021 }, { year: 2021 }],
  [
    epssPrioritizeCves,
    {
      cves: [
        { cve: 'bad', cvssBaseScore: '' },
        { cve: 'other', cvssBaseScore: 0 },
      ],
      severityThreshold: '',
      likelihood: '',
      batchOffset: '',
      date: '',
    },
    { cves: [{ cve: 'bad' }, { cve: 'other', cvssBaseScore: 0 }] },
  ],
] as const)(
  'treats empty optional fields as omitted (case %#)',
  async (definition, form, omitted) => {
    const expected = await submit(definition, omitted);
    expect(expected.isError).not.toBe(true);
    const result = await submit(definition, form);
    expect(result.isError).not.toBe(true);
    expect(result.structuredContent).toEqual(expected.structuredContent);
    expect(result.content).toEqual(expected.content);
    if (definition === epssPrioritizeCves) {
      expect(result.structuredContent).toMatchObject({
        unscoredCves: [{ cve: 'BAD' }, { cve: 'OTHER', cvssBaseScore: 0 }],
      });
    }
  },
);
