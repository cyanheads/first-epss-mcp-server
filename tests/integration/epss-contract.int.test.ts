/**
 * @fileoverview Caller contracts through real EPSS handlers, policies and HTTP parsing.
 * @module tests/integration/epss-contract.int.test
 */
import type { z } from '@cyanheads/mcp-ts-core';
import { JsonRpcErrorCode } from '@cyanheads/mcp-ts-core/errors';
import { runToolContract } from '@cyanheads/mcp-ts-core/testing';
import MarkdownIt from 'markdown-it';
import { afterAll, afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import {
  epssGetScores,
  epssGetTimeseries,
  epssListReference,
  epssPrioritizeCves,
  epssQueryThreshold,
} from '@/mcp-server/tools/definitions/index.js';
import { accountingText, identifierText } from '@/mcp-server/tools/format.js';
import { disposeEpssService, initEpssService, shiftDate } from '@/services/epss/index.js';

const dns = vi.hoisted(() => ({
  lookup: vi.fn(async () => [{ address: '93.184.216.34', family: 4 }]),
  resolve4: vi.fn(async () => ['93.184.216.34']),
  resolve6: vi.fn(async () => []),
}));
vi.mock('node:dns/promises', () => dns);

const date = '2026-10-18';
const realNow = Date.now.bind(Date);
const cve = (n: number) => `CVE-2026-${1000 + n}`;
const ids = (n: number) => Array.from({ length: n }, (_, i) => cve(i));
const row = (id = cve(0), extra: Record<string, unknown> = {}) => ({
  cve: id,
  epss: '0.1',
  percentile: '0.9',
  date,
  ...extra,
});
let calls: URL[];
let api: (url: URL) => Response;
let headerCalls: URL[];
let metadata: (url: URL) => Response;
function envelope(url: URL, data: unknown[], total = data.length) {
  return Response.json({
    status: 'OK',
    'status-code': 200,
    total,
    data,
    limit: Number(url.searchParams.get('limit')),
    offset: Number(url.searchParams.get('offset') ?? 0),
  });
}
type Result = Awaited<ReturnType<typeof runToolContract>>;
function text(result: Result) {
  return result.content.flatMap((block) => (block.type === 'text' ? [block.text] : [])).join('\n');
}
function enriched(result: Result): Record<string, unknown> {
  return result.structuredContent as Record<string, unknown>;
}
function success<T>(result: Result, schema: z.ZodType<T>): T {
  expect(result.isError, text(result)).not.toBe(true);
  return schema.parse(result.structuredContent);
}
function scoreParity(
  value: {
    cve: string;
    epss: number;
    percentile: number;
    date: string;
    modelVersion?: string | undefined;
    modelVersionSource: string;
  },
  rendered: string,
) {
  expect(rendered).toContain(
    `| ${value.cve} | ${value.epss} | ${value.percentile} | ${value.date} | ${value.modelVersion ?? 'unavailable'} | ${value.modelVersionSource} |`,
  );
}
function provenanceParity(
  value: z.infer<typeof epssGetScores.output>['provenance'],
  rendered: string,
) {
  expect(rendered).toContain(`Source: ${value.source}`);
  expect(rendered).toContain(`API URL: ${value.apiUrl}`);
  expect(rendered).toContain(`Retrieved at: ${value.retrievedAt}`);
  expect(rendered).toContain(`Requested date: ${value.requestedDate ?? 'latest available'}`);
  expect(rendered).toContain(`Score dates: ${value.scoreDates.join(', ') || 'none'}`);
  const m = value.modelMetadata;
  expect(rendered).toContain(`Model metadata status: ${m.status}`);
  expect(rendered).toContain(`Model metadata source URL: ${m.sourceUrl ?? 'unavailable'}`);
  expect(rendered).toContain(`Model metadata score date: ${m.scoreDate ?? 'unavailable'}`);
  expect(rendered).toContain(`Model metadata version: ${m.modelVersion ?? 'unavailable'}`);
  expect(rendered).toContain(`Model metadata explanation: ${m.explanation ?? 'none'}`);
}
function errorParity(result: Result, code: number, reason?: string, hint?: string) {
  expect(result.isError).toBe(true);
  expect(result.structuredContent).toMatchObject({
    error: { code, ...(reason ? { data: { reason } } : {}) },
  });
  if (reason) expect(text(result)).toContain(reason);
  if (hint) {
    expect(result.structuredContent).toMatchObject({ error: { data: { recovery: { hint } } } });
    expect(text(result)).toContain(hint);
  }
}
beforeEach(() => {
  vi.useFakeTimers({ toFake: ['Date'] });
  vi.setSystemTime(new Date(`${date}T15:00:00Z`));
  vi.spyOn(Date, 'now').mockImplementation(realNow);
  calls = [];
  headerCalls = [];
  metadata = (url) =>
    url.pathname === '/epss_scores-current.csv.gz' || url.pathname === `/epss_scores-${date}.csv.gz`
      ? new Response(`#model_version:v2026.06.15,score_date:${date}T12:00:00Z\n`)
      : new Response(null, { status: 404 });
  api = (url) =>
    envelope(
      url,
      (url.searchParams.get('cve') ?? '')
        .split(',')
        .filter(Boolean)
        .map((id) => row(id)),
    );
  vi.stubGlobal(
    'fetch',
    vi.fn(async (input: string | URL | Request) => {
      const url = new URL(input instanceof Request ? input.url : String(input));
      if (url.origin === 'https://epss.empiricalsecurity.com') {
        headerCalls.push(url);
        return metadata(url);
      }
      if (url.origin !== 'https://api.first.org' || url.pathname !== '/data/v1/epss')
        throw new Error(`Unexpected URL ${url}`);
      calls.push(url);
      return api(url);
    }),
  );
  initEpssService();
});
afterEach(() => {
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
  vi.useRealTimers();
});
afterAll(() => disposeEpssService());

function batchContinuationTests() {
  it('characterizes normalized first-occurrence order and processed invalid entries', async () => {
    const result = await runToolContract(epssGetScores, {
      cves: ['invalid', cve(2), cve(1), cve(2)],
      date,
    });
    const value = success(result, epssGetScores.output);
    expect(value.processedCount).toBe(3);
    expect(value.duplicateCount).toBe(1);
    expect(value.unscoredCves).toHaveLength(1);
    expect(value.unscoredCves[0]?.cve).toBe('INVALID');
    expect(value.scores.map((score) => score.cve)).toEqual([cve(1), cve(2)]);
  });

  it('returns all 500 processed escaped invalid entries and all 4500 deferred entries without a byte cut', async () => {
    const cves = Array.from({ length: 5000 }, (_, i) => `${i}\\\\|"${'X'.repeat(110)}`);
    const result = await runToolContract(epssGetScores, { cves, date });
    const value = success(result, epssGetScores.output);
    expect(value.processedCount).toBe(500);
    expect(value.returnedCount).toBe(500);
    expect(value.unscoredCves).toHaveLength(500);
    expect(value.deferredCount).toBe(4500);
    expect(value.deferredCves).toHaveLength(4500);
    expect(value.deferredCvesComplete).toBe(true);
    expect(value.nextBatchOffset).toBe(500);
    expect(result.structuredContent).not.toHaveProperty('budgetLimited');
    expect(result.structuredContent).not.toHaveProperty('withheldCount');
    expect(result.structuredContent).not.toHaveProperty('withheldCves');
    expect(result.structuredContent).not.toHaveProperty('withheldCvesComplete');
    expect(text(result)).not.toContain('Response byte budget reached');
  });

  it('returns all fifty complete histories in one call without byte cutting', async () => {
    api = (url) =>
      envelope(
        url,
        (url.searchParams.get('cve') ?? '').split(',').map((id) =>
          row(id, {
            'time-series': Array.from({ length: 30 }, (_, i) => ({
              epss: '0.1',
              percentile: '0.9',
              date: shiftDate(date, -i - 1),
            })),
          }),
        ),
      );
    const result = await runToolContract(epssGetTimeseries, { cves: ids(50), date });
    const value = success(result, epssGetTimeseries.output);
    expect(value.items).toHaveLength(50);
    expect(value.processedCount).toBe(50);
    expect(value.returnedCount).toBe(50);
    expect(value.deferredCount).toBe(0);
    expect(value.deferredCvesComplete).toBe(true);
    expect(value.nextBatchOffset).toBeUndefined();
    expect(calls).toHaveLength(1);
    expect(result.structuredContent).not.toHaveProperty('budgetLimited');
  });

  it.each([false, true])(
    'continues prioritization across the 500-entry workload cap without loss, severity supplied=%s',
    async (withSeverity) => {
      const cves = [
        ...ids(501)
          .reverse()
          .map((id) => ({ cve: id, ...(withSeverity ? { cvssBaseScore: 8 } : {}) })),
        { cve: 'invalid' },
        { cve: cve(500), ...(withSeverity ? { cvssBaseScore: 8 } : {}) },
      ];
      const seen: string[] = [];
      let batchOffset = 0;
      let snapshot: string | undefined;
      let pages = 0;
      for (; pages < 5; pages++) {
        const result = await runToolContract(epssPrioritizeCves, {
          cves,
          batchOffset,
          date: snapshot,
          severityThreshold: 9,
          likelihood: { metric: 'percentile', threshold: 0.8 },
        });
        const value = success(result, epssPrioritizeCves.output);
        const rows = [
          ...Object.values(value.tiers).flat(),
          ...value.epssOnly,
          ...value.unscoredCves,
        ];
        expect(rows).toHaveLength(value.processedCount);
        expect(value.returnedCount).toBe(value.processedCount);
        expect(value.deferredCvesComplete).toBe(true);
        expect(value.deferredCount).toBe(value.deferredCves.length);
        expect(result.structuredContent).not.toHaveProperty('budgetLimited');
        expect(result.structuredContent).not.toHaveProperty('withheldCount');
        expect(value.thresholds).toEqual({
          severityThreshold: 9,
          likelihood: { metric: 'percentile', threshold: 0.8 },
        });
        expect(text(result)).toContain('likelihood metric: percentile');
        const expected = [...new Set(cves.map((entry) => entry.cve.toUpperCase()))].slice(
          batchOffset,
          batchOffset + value.processedCount,
        );
        expect(new Set(rows.map((entry) => entry.cve))).toEqual(new Set(expected));
        for (const row of rows) {
          if ('cvssBaseScore' in row) expect(row.cvssBaseScore).toBe(8);
          seen.push(row.cve);
        }
        snapshot ??= value.provenance.scoreDates[0];
        if (batchOffset > 0) expect(calls.at(-1)?.searchParams.get('date')).toBe(date);
        if (value.nextBatchOffset === undefined) break;
        expect(value.nextBatchOffset).toBe(batchOffset + value.processedCount);
        expect(text(result)).toContain(`batchOffset=${value.nextBatchOffset}`);
        batchOffset = value.nextBatchOffset;
      }
      expect(pages).toBe(1);
      expect(seen).toHaveLength(502);
      expect(new Set(seen).size).toBe(502);
    },
  );

  it('advances invalid entries and normalized duplicates in full 500-entry steps', async () => {
    const cves = Array.from({ length: 1002 }, (_, i) => `${i}\\\\|"${'X'.repeat(40)}`);
    cves[1] = cves[0]!;
    let batchOffset = 0;
    const seen: string[] = [];
    let pages = 0;
    for (; pages < 5; pages++) {
      const result = await runToolContract(epssGetScores, { cves, date, batchOffset });
      const value = success(result, epssGetScores.output);
      expect(value.unscoredCves).toHaveLength(value.processedCount);
      expect(value.returnedCount).toBe(value.processedCount);
      expect(value.duplicateCount).toBe(1);
      expect(value.unscoredCves.map((entry) => entry.cve)).toEqual(
        [...new Set(cves)].slice(batchOffset, batchOffset + value.processedCount),
      );
      expect(value.deferredCvesComplete).toBe(true);
      expect(value.deferredCves).toHaveLength(value.deferredCount!);
      seen.push(...value.unscoredCves.map((entry) => entry.cve));
      if (value.nextBatchOffset === undefined) break;
      expect(value.nextBatchOffset).toBe(batchOffset + 500);
      batchOffset = value.nextBatchOffset;
    }
    expect(pages).toBe(2);
    expect(seen).toEqual([...new Set(cves)]);
    expect(calls).toHaveLength(0);
  });

  it('returns all 500 score or omitted entries on page 1 and defers only the 501st', async () => {
    for (const omitted of [false, true]) {
      api = omitted
        ? (url) => envelope(url, [])
        : (url) =>
            envelope(
              url,
              (url.searchParams.get('cve') ?? '')
                .split(',')
                .filter(Boolean)
                .map((id) => row(id)),
            );
      const result = await runToolContract(epssGetScores, { cves: ids(501), date });
      const value = success(result, epssGetScores.output);
      expect(value.processedCount).toBe(500);
      expect(value.returnedCount).toBe(500);
      expect(value.scores.length + value.unscoredCves.length).toBe(500);
      expect(value.deferredCves).toEqual([cve(500)]);
      expect(value.deferredCount).toBe(1);
      expect(value.deferredCvesComplete).toBe(true);
      expect(value.nextBatchOffset).toBe(500);
      expect(result.structuredContent).not.toHaveProperty('budgetLimited');
      expect(result.structuredContent).not.toHaveProperty('withheldCount');
    }
  });

  it.each([epssGetScores, epssGetTimeseries, epssPrioritizeCves])(
    'returns explicit empty past-end and rejects invalid offsets for $name',
    async (definition) => {
      const cves =
        definition.name === 'epss_prioritize_cves' ? [{ cve: cve(0), cvssBaseScore: 5 }] : [cve(0)];
      const result = await runToolContract(definition, { cves, batchOffset: 100, date });
      expect(result.isError).not.toBe(true);
      expect(result.structuredContent).toMatchObject({
        batchOffset: 100,
        requestedCount: 1,
        processedCount: 0,
        returnedCount: 0,
        deferredCount: 0,
        deferredCvesComplete: true,
      });
      expect(result.structuredContent).not.toHaveProperty('nextBatchOffset');
      expect(result.structuredContent).not.toHaveProperty('withheldCount');
      expect(result.structuredContent).not.toHaveProperty('budgetLimited');
      expect(text(result)).toContain('Batch offset: 100; returned count: 0');
      expect(calls).toHaveLength(0);
      for (const batchOffset of [-1, 0.5, Number.MAX_SAFE_INTEGER + 1]) {
        const invalid = await runToolContract(definition, { cves, batchOffset });
        errorParity(invalid, JsonRpcErrorCode.InvalidParams);
      }
    },
  );

  it('declares unavailable pinned prioritization snapshots on both error surfaces', async () => {
    api = () =>
      new Response(JSON.stringify({ 'status-code': 422, message: ['listNoResults'] }), {
        status: 422,
      });
    const result = await runToolContract(epssPrioritizeCves, {
      cves: [{ cve: cve(0), cvssBaseScore: 8 }],
      date: '2026-10-17',
    });
    errorParity(
      result,
      JsonRpcErrorCode.ValidationError,
      'snapshot_unavailable',
      'Call the same tool with another date or omit date for latest available data.',
    );
  });
}

describe('sparse history and official metadata redirect regressions', () => {
  it('verifies current model provenance through the official dated CSV redirect', async () => {
    const headerUrls: string[] = [];
    vi.stubGlobal(
      'fetch',
      vi.fn(async (input: string | URL | Request) => {
        const url = new URL(input instanceof Request ? input.url : String(input));
        if (url.origin === 'https://api.first.org' && url.pathname === '/data/v1/epss') {
          calls.push(url);
          return api(url);
        }
        if (url.href === 'https://epss.empiricalsecurity.com/epss_scores-current.csv.gz') {
          headerUrls.push(url.href);
          return new Response(null, {
            status: 302,
            headers: { location: 'epss_scores-2026-10-18.csv.gz' },
          });
        }
        if (url.href === 'https://epss.empiricalsecurity.com/epss_scores-2026-10-18.csv.gz') {
          headerUrls.push(url.href);
          return new Response(
            '#model_version:v2026.06.15,score_date:2026-10-18T12:00:00Z\ncve,epss,percentile\n',
          );
        }
        throw new Error(`Unexpected URL ${url}`);
      }),
    );
    const result = await runToolContract(epssGetScores, { cves: [cve(0)] });
    const value = success(result, epssGetScores.output);
    expect(value.provenance.modelMetadata).toEqual({
      status: 'verified',
      sourceUrl: 'https://epss.empiricalsecurity.com/epss_scores-current.csv.gz',
      scoreDate: date,
      modelVersion: 'v2026.06.15',
    });
    expect(value.scores[0]).toMatchObject({
      modelVersion: 'v2026.06.15',
      modelVersionSource: 'csv_header',
    });
    expect(headerUrls).toEqual([
      'https://epss.empiricalsecurity.com/epss_scores-current.csv.gz',
      'https://epss.empiricalsecurity.com/epss_scores-2026-10-18.csv.gz',
    ]);
    scoreParity(value.scores[0]!, text(result));
    provenanceParity(value.provenance, text(result));
    expect(text(result)).not.toContain('could not be verified');
  });

  it('retains the calendar window from thirty sparse preceding observations', async () => {
    const observations = Array.from({ length: 32 }, (_, i) => ({
      date: shiftDate(date, -i - 1),
      epss: (i + 1) / 100,
      percentile: 0.9,
    })).filter((score) => !['2026-10-17', '2026-09-28'].includes(score.date));
    expect(observations).toHaveLength(30);
    api = (url) => envelope(url, [row(cve(0), { epss: 0.8, 'time-series': observations })]);
    const result = await runToolContract(epssGetTimeseries, { cves: [cve(0)] });
    const value = success(result, epssGetTimeseries.output);
    const item = value.items[0]!;
    const retained = observations
      .filter((score) => score.date >= '2026-09-18')
      .sort((a, b) => a.date.localeCompare(b.date));
    expect(item.series).toHaveLength(28);
    expect(
      item.series.map(({ date: day, epss, percentile }) => ({ date: day, epss, percentile })),
    ).toEqual(retained);
    expect(item.requestedWindow).toEqual({ startDate: '2026-09-18', endDate: '2026-10-17' });
    expect(item.observedWindow).toEqual({
      startDate: '2026-09-18',
      endDate: '2026-10-16',
      observationCount: 28,
    });
    expect(item.missingDates).toEqual(['2026-09-28', '2026-10-17']);
    expect(item.delta7d).toBe(0.8 - 0.07);
    expect(item.delta30d).toBe(0.8 - 0.3);
    expect(item.unavailableDeltas).toEqual([]);
    expect(item.deltaComparisons).toEqual([
      { days: 7, baselineDate: '2026-10-11', endpointDate: date, crossesModelBoundary: false },
      { days: 30, baselineDate: '2026-09-18', endpointDate: date, crossesModelBoundary: false },
    ]);
    const rendered = text(result);
    for (const score of [item.current, ...item.series]) scoreParity(score, rendered);
    expect(rendered).not.toContain('2026-09-16');
    expect(rendered).not.toContain('| 2026-09-17 |');
    expect(rendered).toContain('Missing dates: 2026-09-28, 2026-10-17');
    expect(rendered).toContain('observation count: 28');
    expect(rendered).toContain(`delta7d: ${item.delta7d}; delta30d: ${item.delta30d}`);
    provenanceParity(value.provenance, rendered);
  });
});

describe('batch workload boundary and continuation', batchContinuationTests);

describe('pagination and literal accounting regressions', () => {
  const markdown = new MarkdownIt('commonmark');
  function paragraphs(source: string): string[] {
    return markdown
      .parse(source, {})
      .filter((token) => token.type === 'inline')
      .map((token) => {
        expect(token.children?.every((child) => child.type === 'text')).toBe(true);
        return token.children?.map((child) => child.content).join('') ?? '';
      });
  }
  it.each([
    '<B>BAD</B>',
    '**BAD**',
    '[LINK](HTTPS://EXAMPLE.COM)',
    '&COPY;',
    '&#13;',
    'BAD\rNEXT',
    'BAD\nNEXT',
    'BAD\r\nNEXT',
    'BAD\tNEXT',
    'BAD\\|`NEXT',
    '"BAD"',
    'BAD\u0000NEXT',
  ])('recovers malformed identifier %j at the shared formatting seam', (identifier) => {
    const parsed = paragraphs(identifierText(identifier));
    expect(parsed).toHaveLength(1);
    expect(JSON.parse(parsed[0]!)).toBe(identifier);
  });
  it('characterizes genuine omissions without manufacturing scores', async () => {
    api = (url) => envelope(url, []);
    const result = await runToolContract(epssGetScores, { cves: [cve(0)], date });
    expect(result.structuredContent).toMatchObject({
      processedCount: 1,
      unscoredCves: [{ cve: cve(0), reason: 'not_returned' }],
    });
    expect(text(result)).toContain('No requested CVEs were returned');
    expect(calls).toHaveLength(1);
  });
  it.each([epssGetScores, epssGetTimeseries, epssPrioritizeCves])(
    'reports completed normalized input for $name without any fetch',
    async (definition) => {
      const fetches = vi.fn(async () => {
        throw new Error('Unexpected fetch');
      });
      vi.stubGlobal('fetch', fetches);
      for (const batchOffset of [1, 2]) {
        const cves =
          definition === epssPrioritizeCves
            ? [
                { cve: cve(0), cvssBaseScore: 8 },
                { cve: cve(0), cvssBaseScore: 8 },
              ]
            : [cve(0), cve(0)];
        const result = await runToolContract(definition, { cves, date, batchOffset });
        expect(result.isError).not.toBe(true);
        expect(result.structuredContent).toMatchObject({ requestedCount: 1, processedCount: 0 });
        expect(enriched(result).notice).toContain('Batch complete');
        expect(text(result)).toContain('Batch complete');
        expect(text(result)).not.toContain('No requested CVEs');
      }
      expect(fetches).not.toHaveBeenCalled();
    },
  );
  it.each([
    { total: 2, offset: 2 },
    { total: 2, offset: 3 },
    { total: 0, offset: 0 },
  ])('distinguishes discovery completion from global no-match: %j', async ({ total, offset }) => {
    api = (url) => envelope(url, [], total);
    const result = await runToolContract(epssQueryThreshold, { minEpss: 0, date, offset });
    const notice = enriched(result).notice as string;
    expect(notice).toContain(total ? 'Candidate pagination complete' : 'No CVEs matched');
    expect(text(result)).toContain(notice.replaceAll('\n', '\n> '));
  });
  it('describes an empty final exact-year page without a global no-match claim', async () => {
    api = (url) => envelope(url, [row('CVE-2025-2021')], 1);
    const result = await runToolContract(epssQueryThreshold, { year: 2021, limit: 1, date });
    expect(result.structuredContent).toMatchObject({
      pagination: { total: null, totalRelation: 'unknown', hasMore: false, examinedCount: 1 },
    });
    expect(enriched(result).notice).toContain(
      'No exact-year matches occurred in this candidate page',
    );
    expect(text(result)).not.toContain('No CVEs matched');
  });
  it.each([10001, Number.MAX_SAFE_INTEGER])(
    'clamps requested limit %s before fetching',
    async (limit) => {
      api = (url) => envelope(url, []);
      const result = await runToolContract(epssQueryThreshold, { minEpss: 0, limit, date });
      expect(result.isError).not.toBe(true);
      expect(calls).toHaveLength(1);
      expect(calls[0]?.searchParams.get('limit')).toBe('10000');
      expect(result.structuredContent).toMatchObject({
        filters: { limit: 10000 },
        pagination: { limit: 10000 },
      });
      expect(enriched(result).notice).toContain(
        `Requested candidate limit ${limit}; applied limit 10000`,
      );
      expect(text(result)).toContain(`Requested candidate limit ${limit}; applied limit 10000`);
    },
  );
  it('the CommonMark recovery harness rejects interpreted syntax', () => {
    expect(() => paragraphs('**BAD**')).toThrow();
    expect(paragraphs('"BAD\\\\NEXT"')).toEqual(['"BAD\\NEXT"']);
  });
  it.each([epssGetScores, epssGetTimeseries, epssPrioritizeCves])(
    'recovers exact normalized invalid identifier bytes from $name',
    async (definition) => {
      const identifiers = [
        '<b>bad</b>',
        '**bad**',
        '[link](https://example.com)',
        '&copy;',
        'bad\r\nnext\t\\|`',
        'bad\u0000next',
      ];
      const fetches = vi.fn(async () => {
        throw new Error('Unexpected fetch');
      });
      vi.stubGlobal('fetch', fetches);
      const cves =
        definition === epssPrioritizeCves
          ? identifiers.map((cve) => ({ cve, cvssBaseScore: 8 }))
          : identifiers;
      const result = await runToolContract(definition, { cves, date });
      expect(result.isError).not.toBe(true);
      const entries = enriched(result).unscoredCves as { cve: string }[];
      const section = text(result).split('## Unscored CVEs\n')[1]!.split('\n## Deferred CVEs')[0]!;
      const recovered = paragraphs(section).map((line) =>
        JSON.parse(line.split(': invalid_format')[0]!),
      );
      expect(recovered).toEqual(entries.map((entry) => entry.cve));
      expect(recovered).toEqual([
        '<B>BAD</B>',
        '**BAD**',
        '[LINK](HTTPS://EXAMPLE.COM)',
        '&COPY;',
        'BAD\r\nNEXT\t\\|`',
        'BAD\u0000NEXT',
      ]);
      expect(fetches).not.toHaveBeenCalled();
    },
  );
  it.each([epssGetScores, epssGetTimeseries, epssPrioritizeCves])(
    'preserves literal deferred lists and lossless workload-cap continuation for $name',
    async (definition) => {
      const identifiers = Array.from({ length: 510 }, (_, i) => `${i}${'\u0000'.repeat(124)}`);
      if (definition === epssGetTimeseries) {
        identifiers.unshift(...ids(5));
        api = (url) =>
          envelope(
            url,
            (url.searchParams.get('cve') ?? '')
              .split(',')
              .filter(Boolean)
              .map((id) =>
                row(id, {
                  'time-series': Array.from({ length: 30 }, (_, i) => ({
                    date: shiftDate(date, -i - 1),
                    epss: '0.1',
                    percentile: '0.9',
                  })),
                }),
              ),
          );
      }
      const cves =
        definition === epssPrioritizeCves
          ? identifiers.map((cve) => ({ cve, cvssBaseScore: 8 }))
          : identifiers;
      const cap = definition === epssGetTimeseries ? 50 : 500;
      const seen: string[] = [];
      let batchOffset = 0;
      do {
        const result = await runToolContract(definition, { cves, date, batchOffset });
        expect(result.isError, text(result)).not.toBe(true);
        const value = result.structuredContent as {
          returnedCount: number;
          processedCount: number;
          deferredCount: number;
          unscoredCves: { cve: string; cvssBaseScore?: number }[];
          items?: { current: { cve: string } }[];
          deferredCves: string[];
          deferredCvesComplete: boolean;
          nextBatchOffset?: number;
        };
        const normalized = identifiers.map((id) => id.trim().toUpperCase());
        expect(value.returnedCount).toBe(value.processedCount);
        const retained = normalized.slice(batchOffset, batchOffset + value.processedCount);
        expect(value.unscoredCves.map((entry) => entry.cve)).toEqual(
          retained.filter((id) => !id.startsWith('CVE-')),
        );
        if (definition === epssPrioritizeCves)
          expect(value.unscoredCves.every((entry) => entry.cvssBaseScore === 8)).toBe(true);
        const emitted = [
          ...(value.items?.map((item) => item.current.cve) ?? []),
          ...value.unscoredCves.map((entry) => entry.cve),
        ];
        expect(emitted).toEqual(retained);
        seen.push(...emitted);
        expect(value.deferredCves).toEqual(normalized.slice(batchOffset + value.processedCount));
        expect(value.deferredCount).toBe(value.deferredCves.length);
        expect(value.deferredCvesComplete).toBe(true);
        expect(result.structuredContent).not.toHaveProperty('withheldCount');
        expect(result.structuredContent).not.toHaveProperty('withheldCves');
        expect(result.structuredContent).not.toHaveProperty('budgetLimited');
        if (value.deferredCves.length > 0) {
          const lines = text(result).split('## Deferred CVEs\n')[1]!.split('\n');
          const end = lines.findIndex((line) => !line.startsWith('- '));
          const section = lines.slice(0, end === -1 ? lines.length : end).join('\n');
          expect(paragraphs(section).map((line) => JSON.parse(line))).toEqual(value.deferredCves);
        }
        if (batchOffset === 0) {
          expect(value.processedCount).toBe(cap);
          expect(value.deferredCount).toBe(identifiers.length - cap);
        }
        if (value.nextBatchOffset === undefined) break;
        expect(value.nextBatchOffset).toBe(batchOffset + value.processedCount);
        batchOffset = value.nextBatchOffset;
      } while (batchOffset < identifiers.length);
      expect(seen).toEqual(identifiers.map((id) => id.trim().toUpperCase()));
      if (definition !== epssGetTimeseries) expect(calls).toHaveLength(0);
    },
  );
});

describe('threshold workload boundary and full-page return', () => {
  it('renders complete batch accounting text without withheld sections', () => {
    const rendered = accountingText(
      {
        requestedCount: 2,
        processedCount: 1,
        duplicateCount: 0,
        unscoredCves: [],
        deferredCves: ['CVE-2026-1001'],
        deferredCount: 1,
        deferredCvesComplete: true,
        batchOffset: 0,
        returnedCount: 1,
        nextBatchOffset: 1,
      },
      'epss_get_scores',
    );
    expect(rendered).toContain(
      'Batch offset: 0; returned count: 1; deferred count: 1; deferred CVEs complete: true.',
    );
    expect(rendered).toContain('## Deferred CVEs\n- CVE-2026-1001');
    expect(rendered).not.toContain('withheld');
    expect(rendered).not.toContain('original severity inputs');
  });
  it.each([1000, 10000, 10001])(
    'returns every examined match for requested limit %s without response byte cutting',
    async (limit) => {
      const applied = Math.min(limit, 10000);
      const candidates = ids(applied).map((id) => row(id, { date: '2026-10-17' }));
      api = (url) => envelope(url, candidates, applied);
      const result = await runToolContract(epssQueryThreshold, { minEpss: 0, limit });
      const value = success(result, epssQueryThreshold.output);
      expect(value.scores).toHaveLength(applied);
      expect(value.pagination).toEqual({
        offset: 0,
        limit: applied,
        examinedCount: applied,
        returnedCount: applied,
        candidateTotal: applied,
        total: applied,
        totalRelation: 'exact',
        hasMore: false,
      });
      expect(result.structuredContent).not.toHaveProperty('matchOffsets');
      expect(value.pagination).not.toHaveProperty('budgetLimited');
      expect(value.pagination).not.toHaveProperty('withheldCount');
      const notice = (result.structuredContent as Record<string, unknown>).notice as string;
      expect(notice).not.toContain('Response byte budget reached');
      expect(notice).toContain('retry with date=2026-10-17.');
      if (limit > 10000)
        expect(notice).toContain(`Requested candidate limit ${limit}; applied limit 10000.`);
      expect(calls).toHaveLength(1);
    },
  );
  it.each([
    { withYear: false, withRecency: false },
    { withYear: true, withRecency: false },
    { withYear: true, withRecency: true },
  ])(
    'walks all pages by offset + examinedCount without re-fetching candidates: %j',
    async ({ withYear, withRecency }) => {
      const candidates = Array.from({ length: 1500 }, (_, i) =>
        row(`CVE-${withYear && i % 3 !== 1 ? 2025 : 2026}-${10000 + i}`, {
          epss: (1500 - i) / 1500,
        }),
      );
      const expected = candidates.filter((entry) => !withYear || entry.cve.startsWith('CVE-2026-'));
      api = (url) => {
        const start = Number(url.searchParams.get('offset'));
        return envelope(
          url,
          candidates.slice(start, start + Number(url.searchParams.get('limit'))),
          candidates.length,
        );
      };
      const collected: string[] = [];
      let offset = 0;
      let pages = 0;
      let pinnedDate: string | undefined;
      const filters = {
        minEpss: 0,
        ...(withYear ? { year: 2026 } : {}),
        ...(withRecency ? { addedWithinDays: 3 } : {}),
      };
      for (; pages < 5; pages++) {
        const result = await runToolContract(epssQueryThreshold, {
          ...filters,
          limit: 1000,
          offset,
          ...(pinnedDate ? { date: pinnedDate } : {}),
        });
        const value = success(result, epssQueryThreshold.output);
        const pageSlice = candidates.slice(offset, offset + 1000);
        const pageMatches = pageSlice.filter(
          (entry) => !withYear || entry.cve.startsWith('CVE-2026-'),
        );
        expect(value.scores.map((score) => score.cve)).toEqual(
          pageMatches.map((entry) => entry.cve),
        );
        expect(value.pagination.examinedCount).toBe(pageSlice.length);
        expect(value.pagination.returnedCount).toBe(pageMatches.length);
        expect(value.pagination.total).toBe(withYear ? null : candidates.length);
        expect(value.pagination).not.toHaveProperty('budgetLimited');
        expect(value.pagination).not.toHaveProperty('withheldCount');
        provenanceParity(value.provenance, text(result));
        collected.push(...value.scores.map((score) => score.cve));
        if (!withRecency) pinnedDate = value.provenance.scoreDates[0];
        if (!value.pagination.hasMore) {
          expect(value.pagination.nextOffset).toBeUndefined();
          break;
        }
        expect(value.pagination.nextOffset).toBe(offset + pageSlice.length);
        if (withRecency) {
          const guidance = `same filters, limit=1000 and offset=${offset + pageSlice.length}; omit date`;
          expect(enriched(result).notice).toContain(guidance);
          expect(text(result)).toContain(guidance);
        }
        offset = value.pagination.nextOffset!;
      }
      expect(pages).toBe(1);
      expect(collected).toEqual(expected.map((entry) => entry.cve));
      expect(calls).toHaveLength(2);
      const past = await runToolContract(epssQueryThreshold, {
        ...filters,
        limit: 1000,
        offset: candidates.length + 1,
        date: pinnedDate,
      });
      const value = success(past, epssQueryThreshold.output);
      expect(value.scores).toEqual([]);
      expect(value.pagination).toMatchObject({
        examinedCount: 0,
        returnedCount: 0,
        hasMore: false,
      });
      expect(value.pagination.nextOffset).toBeUndefined();
      expect(text(past)).not.toContain('omit date to keep addedWithinDays active');
      expect(text(past)).toContain('No scored records.');
    },
    30000,
  );
  it('characterizes original candidate order and examined counts before exact-year filtering', async () => {
    api = (url) => envelope(url, [row('CVE-2025-1000'), row(cve(2)), row(cve(1))], 4);
    const result = await runToolContract(epssQueryThreshold, { year: 2026 });
    const value = success(result, epssQueryThreshold.output);
    expect(value.scores.map((score) => score.cve)).toEqual([cve(2), cve(1)]);
    expect(value.pagination).toMatchObject({ examinedCount: 3, returnedCount: 2, nextOffset: 3 });
    expect(value.filters).toMatchObject({ year: 2026, limit: 100, offset: 0 });
    for (const score of value.scores) scoreParity(score, text(result));
    provenanceParity(value.provenance, text(result));
    expect(calls).toHaveLength(1);
  });
});

describe('score lookup caller contract', () => {
  it('normalizes comma/newline input, deduplicates and distinguishes zero, invalid and absent', async () => {
    api = (url) => envelope(url, [row(cve(0), { epss: 0, percentile: 0 })]);
    const result = await runToolContract(epssGetScores, {
      cves: ` cve-2026-1000 ,\n${cve(0)},bad\\|id,${cve(1)}`,
      date: '  ',
    });
    const value = success(result, epssGetScores.output);
    expect(value).toMatchObject({
      requestedCount: 3,
      processedCount: 3,
      duplicateCount: 1,
      deferredCves: [],
      scores: [{ cve: cve(0), epss: 0, percentile: 0 }],
      unscoredCves: [
        { cve: 'BAD\\|ID', reason: 'invalid_format' },
        { cve: cve(1), reason: 'not_returned' },
      ],
    });
    expect(calls[0]?.searchParams.get('cve')).toBe(`${cve(0)},${cve(1)}`);
    expect(calls[0]?.searchParams.has('date')).toBe(false);
    const rendered = text(result);
    scoreParity(value.scores[0]!, rendered);
    provenanceParity(value.provenance, rendered);
    expect(rendered).toContain('Requested count: 3; processed count: 3; duplicate count: 1');
    const literalText = new MarkdownIt('commonmark')
      .parse(rendered, {})
      .filter((token) => token.type === 'inline')
      .flatMap((token) => token.children ?? [])
      .map((token) => token.content)
      .join('\n');
    expect(literalText).toContain('"BAD\\\\|ID": invalid_format');
    for (const missing of value.unscoredCves) expect(rendered).toContain(missing.guidance);
  });
  it('sorts equal probability by CVE and preserves explicit historical provenance', async () => {
    api = (url) =>
      envelope(url, [
        row(cve(2), { date: '2025-01-01' }),
        row(cve(1), { date: '2025-01-01', epss: 0.8 }),
        row(cve(0), { date: '2025-01-01' }),
      ]);
    const result = await runToolContract(epssGetScores, { cves: ids(3), date: ' 2025-01-01 ' });
    const value = success(result, epssGetScores.output);
    expect(value.scores.map((score) => score.cve)).toEqual([cve(1), cve(0), cve(2)]);
    expect(value.provenance.requestedDate).toBe('2025-01-01');
    for (const score of value.scores) scoreParity(score, text(result));
    provenanceParity(value.provenance, text(result));
  });
  it.each([
    { tool: epssGetScores, cap: 500 },
    { tool: epssGetTimeseries, cap: 50 },
  ])(
    'accounts for $tool.name cap with each deferred ID once and its next call',
    async ({ tool, cap }) => {
      const result = await runToolContract(tool, { cves: ids(cap + 2) });
      expect(result.isError).not.toBe(true);
      expect(result.structuredContent).toMatchObject({
        requestedCount: cap + 2,
        processedCount: cap,
        duplicateCount: 0,
        deferredCves: ids(cap + 2).slice(cap),
        deferredCvesComplete: true,
      });
      for (const id of ids(cap + 2).slice(cap)) {
        expect(text(result).split(id)).toHaveLength(2);
        expect(calls.some((url) => url.searchParams.get('cve')?.split(',').includes(id))).toBe(
          false,
        );
      }
      expect(text(result)).toContain(`Call ${tool.name} with the original cves`);
      expect(result.structuredContent).toHaveProperty('notice');
      expect(text(result)).toContain('Some CVEs were deferred');
    },
  );
  it('keeps invalid-only lookup empty with an actionable caveat and no I/O', async () => {
    const result = await runToolContract(epssGetScores, { cves: ['bad'] });
    const value = success(result, epssGetScores.output);
    expect(value.scores).toEqual([]);
    expect(value.unscoredCves).toMatchObject([{ reason: 'invalid_format' }]);
    expect(text(result)).toContain('No scored records.');
    expect(text(result)).toContain('No requested CVEs');
    const notice =
      "No requested CVEs were queried because every identifier in this batch has invalid format. Check the identifiers against epss_list_reference with topic='coverage'.";
    expect(result.structuredContent).toMatchObject({ notice });
    expect(text(result)).toContain(notice);
    expect(calls).toEqual([]);
  });
  it('accepts framework-repaired numeric scalar CVEs as explicitly invalid identifiers', async () => {
    const result = await runToolContract(epssGetScores, { cves: 4 });
    const value = success(result, epssGetScores.output);
    expect(value.unscoredCves).toMatchObject([{ cve: '4', reason: 'invalid_format' }]);
    expect(value.requestedCount).toBe(1);
    expect(text(result)).toContain('"4": invalid_format');
    expect(calls).toEqual([]);
  });
  it.each([epssGetScores, epssPrioritizeCves, epssGetTimeseries])(
    'distinguishes invalid-only input from a real omission for $name',
    async (tool) => {
      const cves = tool === epssPrioritizeCves ? [{ cve: 'bad' }] : ['bad'];
      const result = await runToolContract(tool, { cves, date });
      expect(result.structuredContent).toMatchObject({
        notice: expect.stringContaining('No requested CVEs were queried'),
        unscoredCves: [{ reason: 'invalid_format' }],
      });
      expect(text(result)).not.toContain('returned by EPSS');
      expect(calls).toEqual([]);
      expect(headerCalls).toEqual([]);
    },
  );
});

describe('inclusive prioritization policy', () => {
  it('canonicalizes Unicode dash duplicates before conflicting severity checks', async () => {
    const result = await runToolContract(epssPrioritizeCves, {
      cves: [
        { cve: cve(0), cvssBaseScore: 7 },
        { cve: cve(0).replaceAll('-', '−'), cvssBaseScore: 8 },
      ],
    });
    expect(result.structuredContent).toMatchObject({
      error: { data: { reason: 'conflicting_cvss' } },
    });
    expect(calls).toEqual([]);
  });
  it('names prioritization and retains severity and policy in missing-score recovery', async () => {
    api = (url) => envelope(url, []);
    const result = await runToolContract(epssPrioritizeCves, {
      cves: [{ cve: cve(0), cvssBaseScore: 8 }],
      severityThreshold: 6,
      likelihood: { metric: 'percentile', threshold: 0.8 },
    });
    const missing = success(result, epssPrioritizeCves.output).unscoredCves[0]!;
    expect(missing.guidance).toContain('epss_prioritize_cves');
    expect(missing.guidance).toContain('cvssBaseScore');
    expect(missing.guidance).toContain('likelihood');
    expect(text(result)).toContain(missing.guidance);
  });
  it('classifies every cell, equality, missing/zero severity and deterministic ties', async () => {
    const probabilities = [0.1, 0.099, 0.1, 0.099, 0.8, 0.1, 0.1, 0.1];
    api = (url) =>
      envelope(
        url,
        probabilities.map((epss, i) => row(cve(i), { epss, percentile: 0.99 })),
      );
    const severities = [7, 7, 0, 6.9, undefined, 8, 8, 7];
    const result = await runToolContract(epssPrioritizeCves, {
      cves: severities.map((cvssBaseScore, i) => ({
        cve: cve(i),
        ...(cvssBaseScore === undefined ? {} : { cvssBaseScore }),
      })),
    });
    const value = success(result, epssPrioritizeCves.output);
    expect(value.thresholds).toEqual({
      severityThreshold: 7,
      likelihood: { metric: 'epss', threshold: 0.1 },
    });
    expect(
      Object.fromEntries(
        Object.entries(value.tiers).map(([tier, rows]) => [tier, rows.map((score) => score.cve)]),
      ),
    ).toEqual({
      act_now: [cve(5), cve(6), cve(0), cve(7)],
      scheduled: [cve(1)],
      monitor: [cve(2)],
      defer: [cve(3)],
    });
    expect(value.epssOnly).toMatchObject([{ cve: cve(4), highLikelihood: true }]);
    const rendered = text(result);
    for (const [tier, rows] of Object.entries(value.tiers)) {
      expect(rendered).toContain(`## ${tier}`);
      for (const score of rows) {
        expect(score.highSeverity).toBe(score.cvssBaseScore >= 7);
        expect(score.highLikelihood).toBe(score.epss >= 0.1);
        scoreParity(score, rendered);
        expect(rendered).toContain(
          `${score.cve}: CVSS base score: ${score.cvssBaseScore}; highSeverity: ${score.highSeverity}; highLikelihood: ${score.highLikelihood}`,
        );
      }
    }
    for (const score of value.epssOnly) {
      scoreParity(score, rendered);
      expect(rendered).toContain(score.guidance);
    }
    provenanceParity(value.provenance, rendered);
    expect(rendered).toContain('likelihood metric: epss; likelihood threshold: 0.1');
  });
  it('uses percentile only when explicitly selected and preserves omitted score severity', async () => {
    api = (url) => envelope(url, [row(cve(0), { epss: 0.01, percentile: 0.95 })]);
    const result = await runToolContract(epssPrioritizeCves, {
      cves: [
        { cve: cve(0), cvssBaseScore: 10 },
        { cve: cve(1), cvssBaseScore: 0 },
      ],
      likelihood: { metric: 'percentile', threshold: 0.95 },
    });
    const value = success(result, epssPrioritizeCves.output);
    expect(value.tiers.act_now).toMatchObject([{ cve: cve(0), epss: 0.01, highLikelihood: true }]);
    expect(value.unscoredCves).toMatchObject([
      { cve: cve(1), reason: 'not_returned', cvssBaseScore: 0 },
    ]);
    expect(text(result)).toContain('likelihood metric: percentile; likelihood threshold: 0.95');
    expect(text(result)).toContain(`${cve(1)}: not_returned; CVSS base score: 0`);
    expect(text(result)).toContain(value.unscoredCves[0]!.guidance);
    scoreParity(value.tiers.act_now[0]!, text(result));
  });
  it.each(
    [
      [7, 8],
      [undefined, 0],
      [0, undefined],
    ].map((scores) => ({ scores })),
  )('rejects canonical duplicate conflict $scores before I/O', async ({ scores }) => {
    const result = await runToolContract(epssPrioritizeCves, {
      cves: scores.map((score, i) => ({
        cve: i ? ` ${cve(0).toLowerCase()} ` : cve(0),
        ...(score === undefined ? {} : { cvssBaseScore: score }),
      })),
    });
    errorParity(result, JsonRpcErrorCode.ValidationError, 'conflicting_cvss');
    expect(text(result)).toContain(epssPrioritizeCves.errors![0]!.recovery);
    expect(result.structuredContent).toMatchObject({
      error: {
        data: { conflicts: [{ cve: cve(0), values: scores.map((score) => score ?? null) }] },
      },
    });
    expect(calls).toEqual([]);
  });
  it('deduplicates identical zero severity and defers above its work cap', async () => {
    const result = await runToolContract(epssPrioritizeCves, {
      cves: [
        ...ids(501).map((id) => ({ cve: id, cvssBaseScore: 0 })),
        { cve: cve(0), cvssBaseScore: 0 },
      ],
    });
    const value = success(result, epssPrioritizeCves.output);
    expect(value).toMatchObject({
      requestedCount: 501,
      processedCount: 500,
      duplicateCount: 1,
      deferredCves: [cve(500)],
    });
    expect(value.tiers.monitor).toHaveLength(500);
    expect(value.returnedCount).toBe(500);
    expect(text(result).split(cve(500))).toHaveLength(2);
    expect(text(result)).toContain('Call epss_prioritize_cves with the original cves');
  });
  it('detects conflicting CVSS across spaced, underscored, and canonical CVE spellings', async () => {
    const result = await runToolContract(epssPrioritizeCves, {
      cves: [
        { cve: 'CVE 2023 4966', cvssBaseScore: 9.8 },
        { cve: 'cve_2023_4966', cvssBaseScore: 7.5 },
      ],
    });
    expect(result.isError).toBe(true);
    expect(result.structuredContent).toMatchObject({
      error: {
        data: {
          reason: 'conflicting_cvss',
          conflicts: [{ cve: 'CVE-2023-4966', values: [9.8, 7.5] }],
        },
      },
    });
    expect(calls).toEqual([]);
  });
});

describe('exact-date history policy', () => {
  it.each(['2021-04-14', '2021-05-14', '2021-05-15'])(
    'bounds preceding anchors at FIRST coverage: %s',
    async (anchor) => {
      api = (url) => envelope(url, [row(cve(0), { date: anchor })]);
      const result = await runToolContract(epssGetTimeseries, { cves: [cve(0)], date: anchor });
      const item = success(result, epssGetTimeseries.output).items[0]!;
      if (anchor === '2021-05-15') {
        expect(item.previousAnchorDate).toBe('2021-04-14');
        expect(text(result)).toContain('Previous anchor date: 2021-04-14');
      } else {
        expect(item.previousAnchorDate).toBeUndefined();
        expect(text(result)).not.toContain('Previous anchor date:');
      }
      expect(item.current.date).toBe(anchor);
      expect(calls).toHaveLength(1);
    },
  );
  it('continues into the adjacent older window without overlap or gaps', async () => {
    api = (url) => envelope(url, [row(cve(0), { date: url.searchParams.get('date') ?? date })]);
    const first = await runToolContract(epssGetTimeseries, { cves: [cve(0)] });
    const one = success(first, epssGetTimeseries.output).items[0]!;
    const second = await runToolContract(epssGetTimeseries, {
      cves: [cve(0)],
      date: one.previousAnchorDate,
    });
    const two = success(second, epssGetTimeseries.output).items[0]!;
    expect(shiftDate(two.current.date, 1)).toBe(one.requestedWindow.startDate);
    expect(two.requestedWindow.endDate).toBe(shiftDate(two.current.date, -1));
    expect(calls).toHaveLength(2);
    expect(text(second)).toContain(`Previous anchor date: ${two.previousAnchorDate}`);
  });
  it('points to the preceding anchor without fetching another window', async () => {
    const result = await runToolContract(epssGetTimeseries, { cves: [cve(0)] });
    const item = success(result, epssGetTimeseries.output).items[0]!;
    expect(item).toHaveProperty('previousAnchorDate', '2026-09-17');
    expect(text(result)).toContain(`{"cves":["${cve(0)}"],"date":"2026-09-17"}`);
    expect(calls).toHaveLength(1);
  });
  it('rounds only derived deltas and attributes implicit preceding observations like explicit history', async () => {
    api = (url) =>
      envelope(url, [
        row(cve(0), {
          epss: '0.50001',
          'time-series': [{ date: '2026-09-18', epss: '0.5', percentile: '0.9' }],
        }),
      ]);
    const implicit = await runToolContract(epssGetTimeseries, { cves: [cve(0)] });
    const explicit = await runToolContract(epssGetTimeseries, { cves: [cve(0)], date });
    const one = success(implicit, epssGetTimeseries.output).items[0]!;
    const two = success(explicit, epssGetTimeseries.output).items[0]!;
    expect(one.delta30d).toBe(0.00001);
    expect(one.current.epss).toBe(0.50001);
    expect(one.current.modelVersionSource).toBe('csv_header');
    expect(one.series).toEqual(two.series);
    expect(one.series[0]?.modelVersionSource).toBe('published_schedule');
    expect(text(implicit)).toContain('delta30d: 0.00001');
    scoreParity(one.series[0]!, text(implicit));
  });
  it('attributes dated history endpoints and exposes uncertain transition timing', async () => {
    vi.setSystemTime(new Date('2026-11-21T15:00:00Z'));
    const anchor = '2026-11-20';
    const start = '2026-10-21';
    const sevenDays = '2026-11-13';
    const datedPath = (day: string) => `/epss_scores-${day}.csv.gz`;
    api = (url) =>
      envelope(url, [
        row(cve(0), {
          date: anchor,
          'time-series': [row(cve(0), { date: start }), row(cve(0), { date: sevenDays })],
        }),
        row(cve(1), { date: anchor, 'time-series': [row(cve(1), { date: sevenDays })] }),
      ]);
    metadata = (url) => {
      if (url.pathname === datedPath(start))
        return new Response(`#model_version:v2026.06.15,score_date:${start}T12:00:00Z\n`);
      if (url.pathname === datedPath(anchor))
        return new Response(`#model_version:v2026.11.19,score_date:${anchor}T12:00:00Z\n`);
      return new Response(null, { status: 404 });
    };
    const result = await runToolContract(epssGetTimeseries, {
      cves: [cve(0), cve(1)],
      date: anchor,
    });
    const value = success(result, epssGetTimeseries.output);
    expect(value.provenance.modelMetadata).toEqual({
      status: 'verified',
      scoreDate: anchor,
      sourceUrl: `https://epss.empiricalsecurity.com${datedPath(anchor)}`,
      modelVersion: 'v2026.11.19',
    });
    expect(headerCalls.map((url) => url.pathname).sort()).toEqual([
      datedPath(start),
      datedPath(anchor),
    ]);
    expect(value.items[0]).toMatchObject({
      series: [
        { date: start, modelVersionSource: 'csv_header' },
        { date: sevenDays, modelVersionSource: 'unavailable' },
      ],
      modelBoundariesCrossed: [],
      modelBoundaryCoverageThrough: date,
      modelBoundaryCoverageIncomplete: true,
      modelBoundaryEvidence: {
        earlierDate: start,
        earlierVersion: 'v2026.06.15',
        laterDate: anchor,
        laterVersion: 'v2026.11.19',
      },
      deltaComparisons: [
        { days: 7, crossesModelBoundary: false },
        { days: 30, crossesModelBoundary: true },
      ],
    });
    expect(value.items[1]).not.toHaveProperty('modelBoundaryEvidence');
    expect(value.items[1]?.deltaComparisons).toMatchObject([
      { days: 7, crossesModelBoundary: false },
    ]);
    expect(text(result)).toContain(
      `Model version changed between ${start} (v2026.06.15) and ${anchor} (v2026.11.19)`,
    );
    expect(text(result)).toContain('Boundary coverage is incomplete');
    provenanceParity(value.provenance, text(result));
  });
  it('discloses the rollback assumption when scheduled endpoints match across missing days', async () => {
    vi.setSystemTime(new Date('2026-11-21T15:00:00Z'));
    const anchor = '2026-11-20';
    const earlier = '2026-11-13';
    const rollback = '2026-11-17';
    api = (url) =>
      envelope(url, [
        row(cve(0), { date: anchor, 'time-series': [row(cve(0), { date: earlier })] }),
      ]);
    metadata = (url) => {
      const day = url.pathname.slice(13, 23);
      const version = day === rollback ? 'v2026.11.17' : 'v2026.06.15';
      return new Response(`#model_version:${version},score_date:${day}T12:00:00Z\n`);
    };
    const result = await runToolContract(epssGetTimeseries, { cves: [cve(0)], date: anchor });
    const {
      items: [item],
    } = success(result, epssGetTimeseries.output);
    expect(item).toMatchObject({
      current: { modelVersion: 'v2026.06.15', modelVersionSource: 'csv_header' },
      series: [{ date: earlier, modelVersion: 'v2026.06.15', modelVersionSource: 'csv_header' }],
      modelBoundariesCrossed: [],
      modelBoundaryCoverageThrough: anchor,
      deltaComparisons: [{ days: 7, crossesModelBoundary: false }],
    });
    expect(item).not.toHaveProperty('modelBoundaryEvidence');
    expect(headerCalls.map((url) => url.pathname.slice(13, 23)).sort()).toEqual([earlier, anchor]);
    expect(item).not.toHaveProperty('modelBoundaryCoverageIncomplete');
    expect(enriched(result).notice).toContain('rollback');
    expect(text(result)).toContain('rollback');
    expect(text(result)).not.toContain('Model version changed between');
  });
  it('dates a change established by adjacent verified daily headers', async () => {
    vi.setSystemTime(new Date('2026-11-21T15:00:00Z'));
    const anchor = '2026-11-20';
    const earlier = '2026-11-19';
    api = (url) =>
      envelope(url, [
        row(cve(0), { date: anchor, 'time-series': [row(cve(0), { date: earlier })] }),
      ]);
    metadata = (url) => {
      const day = url.pathname.slice(13, 23);
      const version = day === anchor ? 'v2026.11.17' : 'v2026.06.15';
      return new Response(`#model_version:${version},score_date:${day}T12:00:00Z\n`);
    };
    const result = await runToolContract(epssGetTimeseries, { cves: [cve(0)], date: anchor });
    const {
      items: [item],
    } = success(result, epssGetTimeseries.output);
    expect(item?.modelBoundariesCrossed).toEqual([
      { date: anchor, fromModel: 'v2026.06.15', toModel: 'v2026.11.17' },
    ]);
    expect(item).not.toHaveProperty('modelBoundaryEvidence');
    expect(item).not.toHaveProperty('modelBoundaryCoverageIncomplete');
    expect(text(result)).toContain(`${anchor}: v2026.06.15 → v2026.11.17`);
  });
  it('retains nested observations, exact deltas, gaps, ties and a model transition', async () => {
    const anchor = '2026-06-15';
    const observations = [
      { date: '2026-06-14', epss: 0.8, percentile: 0.99 },
      { date: '2026-05-16', epss: 0.2, percentile: 0.4 },
      { date: '2026-06-08', epss: 0.3, percentile: 0.5 },
    ];
    api = (url) =>
      envelope(url, [
        row(cve(0), { date: anchor, epss: 0.8, percentile: 0.99, 'time-series': observations }),
      ]);
    const result = await runToolContract(epssGetTimeseries, { cves: [cve(0)], date: anchor });
    const value = success(result, epssGetTimeseries.output);
    const item = value.items[0]!;
    expect(item).toMatchObject({
      current: { cve: cve(0), date: anchor, epss: 0.8 },
      series: [
        { date: '2026-05-16', epss: 0.2 },
        { date: '2026-06-08', epss: 0.3 },
        { date: '2026-06-14', epss: 0.8 },
      ],
      requestedWindow: { startDate: '2026-05-16', endDate: '2026-06-14' },
      observedWindow: { startDate: '2026-05-16', endDate: '2026-06-14', observationCount: 3 },
      unavailableDeltas: [],
      deltaComparisons: [
        { days: 7, baselineDate: '2026-06-08', endpointDate: anchor, crossesModelBoundary: true },
        { days: 30, baselineDate: '2026-05-16', endpointDate: anchor, crossesModelBoundary: true },
      ],
      peak: { epss: 0.8, dates: ['2026-06-14', anchor] },
      modelBoundariesCrossed: [{ date: anchor, fromModel: 'EPSS v4', toModel: 'EPSS v5' }],
      modelBoundaryCoverageThrough: date,
    });
    expect(item.delta7d).toBe(0.8 - 0.3);
    expect(item.delta30d).toBe(0.6);
    expect(item.missingDates).toEqual(
      Array.from({ length: 30 }, (_, i) => shiftDate(anchor, i - 30)).filter(
        (day) => !observations.some((score) => score.date === day),
      ),
    );
    const rendered = text(result);
    for (const score of [item.current, ...item.series]) scoreParity(score, rendered);
    provenanceParity(value.provenance, rendered);
    expect(rendered).toContain('Requested window: 2026-05-16 through 2026-06-14');
    expect(rendered).toContain(
      'Observed window: 2026-05-16 through 2026-06-14; observation count: 3',
    );
    expect(rendered).toContain(`Missing dates: ${item.missingDates.join(', ')}`);
    expect(rendered).toContain(
      `delta7d: ${item.delta7d}; delta30d: ${item.delta30d}; unavailable deltas (days): none`,
    );
    for (const comparison of item.deltaComparisons)
      expect(rendered).toContain(
        `${comparison.days} days; baseline date: ${comparison.baselineDate}; endpoint date: ${comparison.endpointDate}; crosses model boundary: true`,
      );
    expect(rendered).toContain('Peak EPSS: 0.8; dates: 2026-06-14, 2026-06-15');
    expect(rendered).toContain('2026-06-15: EPSS v4 → EPSS v5');
    expect(rendered).toContain(`Model boundary coverage through: ${date}`);
  });
  it('never substitutes nearby dates for absent baselines and preserves an empty history', async () => {
    api = (url) =>
      envelope(url, [
        row(cve(0), { 'time-series': [{ date: '2026-10-12', epss: 0.9, percentile: 0.9 }] }),
        row(cve(1)),
      ]);
    const result = await runToolContract(epssGetTimeseries, { cves: ids(2) });
    const value = success(result, epssGetTimeseries.output);
    for (const item of value.items) {
      expect(item.delta7d).toBeUndefined();
      expect(item.delta30d).toBeUndefined();
      expect(item.unavailableDeltas).toEqual([7, 30]);
      expect(item.deltaComparisons).toEqual([]);
      expect(item.modelBoundariesCrossed).toEqual([]);
    }
    expect(value.items[0]?.peak).toEqual({ epss: 0.9, dates: ['2026-10-12'] });
    expect(value.items[1]?.series).toEqual([]);
    expect(value.items[1]?.observedWindow).toBeUndefined();
    expect(value.items[1]?.missingDates).toHaveLength(30);
    expect(text(result)).toContain('Observed window: unavailable');
    expect(text(result)).toContain(
      'delta7d: unavailable; delta30d: unavailable; unavailable deltas (days): 7, 30',
    );
  });
  it('does not mark a baseline equal to a transition as crossing it', async () => {
    api = (url) =>
      envelope(url, [
        row(cve(0), {
          date: '2026-06-22',
          'time-series': [{ date: '2026-06-15', epss: 0.1, percentile: 0.9 }],
        }),
      ]);
    const result = await runToolContract(epssGetTimeseries, { cves: [cve(0)], date: '2026-06-22' });
    const value = success(result, epssGetTimeseries.output);
    expect(value.items[0]?.deltaComparisons).toEqual([
      {
        days: 7,
        baselineDate: '2026-06-15',
        endpointDate: '2026-06-22',
        crossesModelBoundary: false,
      },
    ]);
    expect(value.items[0]?.modelBoundariesCrossed).toEqual([]);
    expect(text(result)).toContain('crosses model boundary: false');
  });
  it('orders history anchors by EPSS then CVE while preserving explicit missing items', async () => {
    api = (url) => envelope(url, [row(cve(2)), row(cve(1), { epss: 0.8 }), row(cve(0))]);
    const result = await runToolContract(epssGetTimeseries, { cves: [...ids(4), 'bad'] });
    const value = success(result, epssGetTimeseries.output);
    expect(value.items.map((item) => item.current.cve)).toEqual([cve(1), cve(0), cve(2)]);
    expect(value.unscoredCves).toMatchObject([
      { cve: cve(3), reason: 'not_returned' },
      { cve: 'BAD', reason: 'invalid_format' },
    ]);
    for (const missing of value.unscoredCves) {
      expect(text(result)).toContain(
        `${missing.reason === 'invalid_format' ? JSON.stringify(missing.cve) : missing.cve}: ${missing.reason}`,
      );
      expect(text(result)).toContain(missing.guidance);
    }
  });
});

describe('discovery candidate pagination', () => {
  it.each([
    { addedWithinDays: 1, date },
    { addedWithinDays: 3, date: ` \u00a0${date} \t`, minEpss: 0, year: 2026 },
  ])('rejects dated recency before I/O: %j', async (input) => {
    const result = await runToolContract(epssQueryThreshold, input);
    errorParity(
      result,
      JsonRpcErrorCode.ValidationError,
      'invalid_filter_combination',
      'Omit date to filter by addedWithinDays, or remove addedWithinDays and keep another qualifying filter to search a dated snapshot.',
    );
    expect(result.structuredContent).toMatchObject({ error: { data: { retryable: false } } });
    expect(text(result)).toContain('not retryable');
    expect(calls).toEqual([]);
  });
  it('continues undated recency through empty and populated exact-year pages', async () => {
    const candidates = [row('CVE-2025-2021'), row('CVE-2021-1000'), row('CVE-2021-1001')];
    api = (url) => {
      const offset = Number(url.searchParams.get('offset'));
      return envelope(url, candidates.slice(offset, offset + 1), candidates.length);
    };
    const filters = { addedWithinDays: 3, limit: 1, year: 2021 };
    let offset = 0;
    for (const [index, expected] of [[], ['CVE-2021-1000'], ['CVE-2021-1001']].entries()) {
      const result = await runToolContract(epssQueryThreshold, { ...filters, offset });
      const value = success(result, epssQueryThreshold.output);
      expect(value.filters).toEqual({ ...filters, offset: index, sort: 'epss' });
      expect(value.scores.map((score) => score.cve)).toEqual(expected);
      expect(value.provenance.scoreDates).toEqual([date]);
      expect(value.pagination.nextOffset).toBe(index < 2 ? index + 1 : undefined);
      if (index < 2) {
        expect(enriched(result).notice).toContain('omit date');
        expect(text(result)).toContain('omit date');
        expect(text(result)).not.toContain(`date=${date}, offset=`);
        offset = value.pagination.nextOffset!;
      }
    }
    expect(calls.map((url) => url.searchParams.get('days'))).toEqual(['3', '3', '3']);
    expect(calls.every((url) => !url.searchParams.has('date'))).toBe(true);
  });
  it('treats a whitespace-only date as latest for addition recency', async () => {
    api = (url) => envelope(url, [row()]);
    const result = await runToolContract(epssQueryThreshold, {
      addedWithinDays: 3,
      date: ' \u00a0 ',
    });
    expect(success(result, epssQueryThreshold.output).filters).not.toHaveProperty('date');
    expect(calls[0]?.searchParams.get('days')).toBe('3');
    expect(calls[0]?.searchParams.has('date')).toBe(false);
    expect(text(result)).toContain('addedWithinDays: 3; date: latest available');
  });
  it('continues after a zero-retained page and pins the second page date', async () => {
    api = (url) =>
      envelope(
        url,
        Number(url.searchParams.get('offset')) === 0
          ? [row('CVE-2025-1000'), row('CVE-2024-1000')]
          : [row('CVE-2021-1000')],
        3,
      );
    const first = await runToolContract(epssQueryThreshold, { year: 2021, limit: 2 });
    const one = success(first, epssQueryThreshold.output);
    expect(one.scores).toEqual([]);
    expect(one.pagination).toEqual({
      offset: 0,
      limit: 2,
      examinedCount: 2,
      returnedCount: 0,
      candidateTotal: 3,
      total: null,
      totalRelation: 'unknown',
      hasMore: true,
      nextOffset: 2,
    });
    expect(one.provenance.scoreDates).toEqual([date]);
    expect(text(first)).toContain(
      `Call epss_query_threshold with the same filters and limit, date=${date}, offset=2`,
    );
    expect(text(first)).toContain(
      'examinedCount: 2; returnedCount: 0; candidateTotal: 3; total: null; totalRelation: unknown; hasMore: true; nextOffset: 2',
    );
    expect(first.structuredContent).toHaveProperty('notice');
    expect(text(first)).toContain('No exact-year matches occurred');
    const second = await runToolContract(epssQueryThreshold, {
      year: 2021,
      limit: 2,
      offset: one.pagination.nextOffset,
      date: one.provenance.scoreDates[0],
    });
    const two = success(second, epssQueryThreshold.output);
    expect(two.pagination).toEqual({
      offset: 2,
      limit: 2,
      examinedCount: 1,
      returnedCount: 1,
      candidateTotal: 3,
      total: null,
      totalRelation: 'unknown',
      hasMore: false,
    });
    expect(calls[1]?.searchParams.get('date')).toBe(date);
    expect(calls[1]?.searchParams.get('offset')).toBe('2');
    scoreParity(two.scores[0]!, text(second));
    provenanceParity(two.provenance, text(second));
    expect(text(second)).toContain(
      `year: 2021; addedWithinDays: unset; date: ${date}; limit: 2; offset: 2`,
    );
  });
  it('renders exact totals and equal inclusive bounds with undated addition recency', async () => {
    api = (url) => envelope(url, [row()]);
    const result = await runToolContract(epssQueryThreshold, {
      minEpss: 0.1,
      maxEpss: 0.1,
      minPercentile: 0,
      maxPercentile: 1,
      addedWithinDays: 3,
      limit: 1,
    });
    const value = success(result, epssQueryThreshold.output);
    expect(value.pagination).toEqual({
      offset: 0,
      limit: 1,
      examinedCount: 1,
      returnedCount: 1,
      candidateTotal: 1,
      total: 1,
      totalRelation: 'exact',
      hasMore: false,
    });
    expect(Object.fromEntries(calls[0]!.searchParams)).toEqual({
      'epss-gt': '0.1',
      'epss-lt': '0.1',
      'percentile-gt': '0',
      'percentile-lt': '1',
      days: '3',
      sort: '-epss',
      limit: '1',
      offset: '0',
    });
    expect(text(result)).toContain(
      'minEpss: 0.1; maxEpss: 0.1; minPercentile: 0; maxPercentile: 1',
    );
    expect(text(result)).toContain(
      'year: unset; addedWithinDays: 3; date: latest available; limit: 1; offset: 0',
    );
    scoreParity(value.scores[0]!, text(result));
  });
  it('accepts the maximum candidate limit and unit-interval endpoints', async () => {
    api = (url) => envelope(url, [row(cve(0), { epss: 1, percentile: 0 })]);
    const result = await runToolContract(epssQueryThreshold, {
      minEpss: 0,
      maxEpss: 1,
      minPercentile: 0,
      maxPercentile: 1,
      limit: 10000,
    });
    const value = success(result, epssQueryThreshold.output);
    expect(value.pagination.limit).toBe(10000);
    expect(value.scores[0]).toMatchObject({ epss: 1, percentile: 0 });
    scoreParity(value.scores[0]!, text(result));
    expect(text(result)).toContain('limit: 10000');
  });
  it.each([
    { total: 0, offset: 0 },
    { total: 2, offset: 9 },
  ])('keeps exhausted/empty discovery explicit: %j', async ({ total, offset }) => {
    api = (url) => envelope(url, [], total);
    const result = await runToolContract(epssQueryThreshold, { minEpss: 0, offset });
    const value = success(result, epssQueryThreshold.output);
    expect(value.scores).toEqual([]);
    expect(value.pagination).toEqual({
      offset,
      limit: 100,
      examinedCount: 0,
      returnedCount: 0,
      candidateTotal: total,
      total,
      totalRelation: 'exact',
      hasMore: false,
    });
    expect(value.provenance.scoreDates).toEqual([]);
    expect(text(result)).toContain('No scored records.');
    expect(text(result)).toContain(
      `candidateTotal: ${total}; total: ${total}; totalRelation: exact; hasMore: false; nextOffset: none`,
    );
    provenanceParity(value.provenance, text(result));
  });
  it.each([{}, { minEpss: 0.8, maxEpss: 0.2 }, { minPercentile: 0.9, maxPercentile: 0.1 }])(
    'returns actionable invalid filter reasons: %j',
    async (input) => {
      const result = await runToolContract(epssQueryThreshold, input);
      errorParity(
        result,
        JsonRpcErrorCode.ValidationError,
        'invalid_filter_combination',
        epssQueryThreshold.errors![0]!.recovery,
      );
      expect(calls).toEqual([]);
    },
  );
});

describe('reference and failure consumption paths', () => {
  it.each([epssGetScores, epssGetTimeseries, epssPrioritizeCves])(
    'distinguishes a missing latest score from a dated omission for $name',
    async (definition) => {
      api = (url) => envelope(url, [row(cve(0))]);
      const ids = [cve(0), cve(1), 'BAD'];
      const cves =
        definition === epssPrioritizeCves ? ids.map((cve) => ({ cve, cvssBaseScore: 0 })) : ids;
      for (const input of [{ cves }, { cves, date: ' ' }, { cves, date }]) {
        const result = await runToolContract(definition, input);
        const { unscoredCves } = definition.output.parse(result.structuredContent);
        const missing = unscoredCves[0]!;
        expect(missing.reason).toBe('not_returned');
        expect(missing.guidance).toContain('CVE record');
        expect(missing.guidance).toContain('earlier date');
        expect(missing.guidance).toContain(definition.name);
        expect(missing.guidance.includes('later date')).toBe(input.date === date);
        expect(missing.guidance.includes('epss_get_scores')).toBe(definition === epssGetScores);
        expect(text(result)).toContain(missing.guidance);
        expect(unscoredCves[1]?.reason).toBe('invalid_format');
        expect(unscoredCves[1]?.guidance).not.toContain('earlier date');
        if (definition === epssPrioritizeCves) expect(missing).toMatchObject({ cvssBaseScore: 0 });
      }
    },
  );
  it.each([epssGetScores, epssGetTimeseries, epssPrioritizeCves])(
    'explains v1 omissions and preserves ordinary omissions for $name',
    async (definition) => {
      const old = 'CVE-2014-0160';
      const scored = 'CVE-2021-41773';
      const other = 'CVE-2017-0001';
      const identifiers = [old, scored, other, 'BAD'];
      const cves =
        definition === epssPrioritizeCves
          ? identifiers.map((cve) => ({ cve, cvssBaseScore: 6.5 }))
          : identifiers;
      api = (url) => {
        const anchor = url.searchParams.get('date')!;
        const requested = url.searchParams.get('cve')?.split(',');
        return envelope(url, requested?.includes(scored) ? [row(scored, { date: anchor })] : []);
      };
      for (const anchor of ['2021-04-14', '2022-02-03', '2022-02-04']) {
        const result = await runToolContract(definition, { cves, date: anchor });
        expect(result.isError).not.toBe(true);
        const unscored = enriched(result).unscoredCves as {
          cve: string;
          reason: string;
          guidance: string;
          cvssBaseScore?: number;
        }[];
        expect(unscored.map(({ cve, reason }) => ({ cve, reason }))).toEqual([
          { cve: old, reason: 'not_returned' },
          { cve: other, reason: 'not_returned' },
          { cve: 'BAD', reason: 'invalid_format' },
        ]);
        if (anchor < '2022-02-04') {
          expect(unscored[0]?.guidance).toContain('EPSS v1 scored only CVEs from 2017 onward');
          expect(unscored[0]?.guidance).toContain('on or after 2022-02-04');
        } else {
          expect(unscored[0]?.guidance).not.toContain('EPSS v1');
        }
        expect(unscored[1]?.guidance).not.toContain('EPSS v1');
        expect(unscored[2]?.guidance).not.toContain('EPSS v1');
        for (const entry of unscored) {
          expect(entry.guidance).toContain(definition.name);
          expect(text(result)).toContain(entry.guidance);
          if (definition === epssPrioritizeCves) {
            expect(entry.cvssBaseScore).toBe(6.5);
            expect(entry.guidance).toContain('cvssBaseScore');
            expect(entry.guidance).toContain('likelihood');
          }
        }
      }
      const onlyOld = definition === epssPrioritizeCves ? [{ cve: old }] : [old];
      const result = await runToolContract(definition, { cves: onlyOld, date: '2022-02-03' });
      expect(enriched(result)).toMatchObject({
        unscoredCves: [
          { cve: old, reason: 'not_returned', guidance: expect.stringContaining('2022-02-04') },
        ],
      });
      expect(text(result)).toContain('No requested CVEs were returned');
      expect(text(result)).toContain('on or after 2022-02-04');
    },
  );
  it('documents the historical coverage and recency continuation in the coverage reference', async () => {
    const result = await runToolContract(epssListReference, { topic: 'coverage' });
    const value = success(result, epssListReference.output);
    const facts = value.topics[0]?.facts ?? [];
    for (const phrase of [
      'EPSS v1 scored only CVEs from 2017 onward',
      'omit date for addedWithinDays',
    ]) {
      expect(facts.some((fact) => fact.includes(phrase))).toBe(true);
      expect(text(result)).toContain(phrase);
    }
    expect(calls).toEqual([]);
  });
  it('keeps invalid filters distinct from upstream shape and transport errors on both surfaces', async () => {
    const result = await runToolContract(epssQueryThreshold, { limit: 5 });
    expect(result.structuredContent).toMatchObject({
      error: {
        message: 'Supply a qualifying filter and ordered inclusive bounds.',
        data: { retryable: false, reason: 'invalid_filter_combination' },
      },
    });
    expect(text(result)).toContain('Supply a qualifying filter and ordered inclusive bounds.');
    expect(calls).toEqual([]);
  });
  it.each([epssGetScores, epssGetTimeseries])(
    '$name omits irrelevant CVSS clauses for unscored CVEs',
    async (tool) => {
      api = (url) => envelope(url, []);
      const result = await runToolContract(tool, { cves: [cve(0)] });
      expect(text(result)).toContain('not_returned');
      expect(text(result)).not.toContain('CVSS');
    },
  );
  it('advances the next CVE year at UTC rollover without a restart', async () => {
    const tooEarly = await runToolContract(epssQueryThreshold, { year: 2028 });
    errorParity(tooEarly, JsonRpcErrorCode.ValidationError, 'invalid_year');
    expect(calls).toEqual([]);
    vi.setSystemTime(new Date('2027-01-01T00:00:00Z'));
    api = (url) => envelope(url, []);
    const result = await runToolContract(epssQueryThreshold, { year: 2027 });
    success(result, epssQueryThreshold.output);
    expect(calls[0]?.searchParams.get('q')).toBe('2027');
    const next = await runToolContract(epssQueryThreshold, { year: 2028 });
    success(next, epssQueryThreshold.output);
    expect(calls[1]?.searchParams.get('q')).toBe('2028');
    const future = await runToolContract(epssQueryThreshold, { year: 2029 });
    errorParity(future, JsonRpcErrorCode.ValidationError, 'invalid_year');
    expect(text(future)).toContain('2028');
    expect(calls).toHaveLength(2);
  });
  it.each([epssGetScores, epssGetTimeseries, epssQueryThreshold])(
    '$name explains unavailable snapshots without exposing upstream text',
    async (tool) => {
      api = () =>
        Response.json(
          {
            'status-code': 422,
            message: ['listNoResults'],
            data: { error: ['listNoResults'] },
            private: 'never expose',
          },
          { status: 422 },
        );
      const result = await runToolContract(tool, {
        ...(tool.name === 'epss_query_threshold' ? { minEpss: 0 } : { cves: [cve(0)] }),
        date: '2026-10-17',
      });
      expect(result.structuredContent).toMatchObject({
        error: { data: { reason: 'snapshot_unavailable', retryable: false } },
      });
      expect(text(result)).toContain('2026-10-17');
      expect(text(result)).toContain('another date');
      expect(JSON.stringify(result)).not.toContain('never expose');
    },
  );
  it('keeps unrelated 422 responses as HTTP failures', async () => {
    api = () => Response.json({ message: ['other'], private: 'never expose' }, { status: 422 });
    const result = await runToolContract(epssGetScores, { cves: [cve(0)], date });
    expect(result.structuredContent).not.toHaveProperty('error.data.reason');
    expect(text(result)).toContain('HTTP 422');
    expect(JSON.stringify(result)).not.toContain('never expose');
  });
  it.each(['all', 'interpretation', 'models', 'coverage', 'prioritization'] as const)(
    'renders every nested fact and source for %s',
    async (topic) => {
      const result = await runToolContract(epssListReference, { topic });
      const value = success(result, epssListReference.output);
      expect(value.verifiedAt).toBe(date);
      expect(value.topics.map((item) => item.topic)).toEqual(
        topic === 'all' ? ['interpretation', 'models', 'coverage', 'prioritization'] : [topic],
      );
      expect(text(result)).toContain(`Verified at: ${date}`);
      for (const item of value.topics) {
        expect(item.facts.length).toBeGreaterThan(3);
        expect(item.sources.length).toBeGreaterThan(0);
        expect(text(result)).toContain(`## ${item.topic}`);
        for (const detail of [item.guidance, ...item.facts, ...item.sources])
          expect(text(result)).toContain(detail);
      }
      expect(calls).toEqual([]);
    },
  );
  it('defaults reference to all topics', async () => {
    const result = await runToolContract(epssListReference, {});
    expect(success(result, epssListReference.output).topics).toHaveLength(4);
    expect(text(result)).toContain('## prioritization');
  });
  it.each([epssGetScores, epssGetTimeseries, epssPrioritizeCves, epssQueryThreshold])(
    '$name preserves declared shape errors and recovery on both paths',
    async (tool) => {
      api = () => Response.json({ status: 'OK', data: 'invalid' });
      const input =
        tool.name === 'epss_query_threshold'
          ? { minEpss: 0 }
          : tool.name === 'epss_prioritize_cves'
            ? { cves: [{ cve: cve(0) }] }
            : { cves: [cve(0)] };
      const result = await runToolContract(tool, input);
      const contract = tool.errors!.find((error) => error.reason === 'upstream_shape')!;
      errorParity(result, JsonRpcErrorCode.SerializationError, 'upstream_shape', contract.recovery);
      expect(text(result)).not.toContain('node_modules');
    },
  );
  it.each([
    { tool: epssGetScores, input: { cves: { nested: 4 } } },
    { tool: epssGetScores, input: { cves: [' '] } },
    { tool: epssGetScores, input: { cves: ids(5001) } },
    { tool: epssGetScores, input: { cves: [cve(0)], date: '2026-02-30' } },
    { tool: epssGetTimeseries, input: { cves: [], date: date } },
    { tool: epssGetTimeseries, input: { cves: [cve(0)], date: '2021-04-13' } },
    { tool: epssGetTimeseries, input: { cves: [cve(0)], date: '2026-10-19' } },
    { tool: epssPrioritizeCves, input: { cves: [{ cve: cve(0), cvssBaseScore: 'seven' }] } },
    { tool: epssPrioritizeCves, input: { cves: [{ cve: cve(0), cvssBaseScore: 11 }] } },
    {
      tool: epssPrioritizeCves,
      input: { cves: [{ cve: cve(0) }], likelihood: { metric: 'epss', threshold: 1.1 } },
    },
    {
      tool: epssPrioritizeCves,
      input: { cves: [{ cve: cve(0) }], likelihood: { metric: 'both', threshold: 0.1 } },
    },
    { tool: epssQueryThreshold, input: { minEpss: 'not numeric' } },
    { tool: epssQueryThreshold, input: { minEpss: 0, limit: Number.MAX_SAFE_INTEGER + 1 } },
    { tool: epssQueryThreshold, input: { minEpss: 0, offset: -1 } },
    { tool: epssListReference, input: { topic: 'unknown' } },
  ])('rejects malformed caller input before network %#', async ({ tool, input }) => {
    const result = await runToolContract(tool, input);
    errorParity(result, JsonRpcErrorCode.InvalidParams);
    expect(text(result)).toContain(tool.name);
    expect(calls).toEqual([]);
  });
});

describe('notice trailer rendering and #24/#25/#26 tool contracts', () => {
  const markdown = new MarkdownIt('commonmark');
  function expectBlockquoteNotice(result: Result, lines: string[]) {
    expect(result.isError, text(result)).not.toBe(true);
    const { notice } = enriched(result);
    expect(notice).toBe(lines.join('\n'));
    const trailer = result.content.at(-1);
    expect(trailer?.type).toBe('text');
    const tokens = markdown.parse(trailer?.type === 'text' ? trailer.text : '', {});
    expect(tokens.map((token) => token.type)).toEqual([
      'blockquote_open',
      'paragraph_open',
      'inline',
      'paragraph_close',
      'blockquote_close',
    ]);
    expect(tokens[2]?.content).toBe(lines.join('\n'));
  }

  it('renders a single-line notice as a CommonMark blockquote', async () => {
    const result = await runToolContract(epssGetScores, { cves: ['bad'] });
    expectBlockquoteNotice(result, [
      "No requested CVEs were queried because every identifier in this batch has invalid format. Check the identifiers against epss_list_reference with topic='coverage'.",
    ]);
  });

  it('renders a multi-line notice with every line quoted', async () => {
    api = (url) => envelope(url, [row(cve(0), { date: '2026-10-17' })]);
    const result = await runToolContract(epssQueryThreshold, { minEpss: 0, limit: 10001 });
    const notice = enriched(result).notice as string;
    const lines = notice.split('\n');
    expect(lines).toHaveLength(2);
    expect(lines[0]).toContain('The current CSV header does not verify the returned score date');
    expect(lines[0]).toContain('retry with date=2026-10-17.');
    expect(lines[1]).toBe('Requested candidate limit 10001; applied limit 10000.');
    expectBlockquoteNotice(result, lines);
  });

  it('scores spaced and underscored CVE forms in both string and array input and deduplicates them', async () => {
    api = (url) =>
      envelope(
        url,
        (url.searchParams.get('cve') ?? '')
          .split(',')
          .filter(Boolean)
          .map((id) => row(id)),
      );
    for (const cves of [
      'CVE 2023 4966, cve_2023_4966, CVE-2023 4966, CVE 2023-4966, CVE-2024-0001',
      ['CVE 2023 4966', 'cve_2023_4966', 'CVE-2023 4966', 'CVE 2023-4966', 'CVE-2024-0001'],
    ]) {
      const result = await runToolContract(epssGetScores, { cves });
      const value = success(result, epssGetScores.output);
      expect(value.requestedCount).toBe(2);
      expect(value.processedCount).toBe(2);
      expect(value.duplicateCount).toBe(3);
      expect(value.scores.map((s) => s.cve)).toEqual(['CVE-2023-4966', 'CVE-2024-0001']);
      expect(value.unscoredCves).toEqual([]);
    }
  });

  it('skips dated CSV header fetches for EPSS v1 dates across all four API tools with zero notices', async () => {
    metadata = () => new Response('cve,epss,percentile\nCVE-2021-30807,0.00786,0.5296\n');
    api = (url) =>
      envelope(url, [
        {
          cve: 'CVE-2021-41773',
          epss: '0.929500000',
          percentile: '0.999780690',
          date: '2021-12-01',
        },
      ]);
    const scoresRes = await runToolContract(epssGetScores, {
      cves: ['CVE-2021-41773'],
      date: '2021-12-01',
    });
    expect(enriched(scoresRes).notice).toBeUndefined();
    expect(success(scoresRes, epssGetScores.output).provenance.modelMetadata.status).toBe(
      'inferred',
    );
    const tsRes = await runToolContract(epssGetTimeseries, {
      cves: ['CVE-2021-41773'],
      date: '2021-12-01',
    });
    expect(enriched(tsRes).notice).toBeUndefined();
    const prioRes = await runToolContract(epssPrioritizeCves, {
      cves: [{ cve: 'CVE-2021-41773', cvssBaseScore: 7.5 }],
      date: '2021-12-01',
    });
    expect(enriched(prioRes).notice).toBeUndefined();
    const threshRes = await runToolContract(epssQueryThreshold, {
      minEpss: 0.9,
      date: '2021-12-01',
    });
    expect(enriched(threshRes).notice).toBeUndefined();
    expect(headerCalls).toEqual([]);
  });

  it('verifies implicit latest via dated CSV fallback across all four API tools when current CSV leads API', async () => {
    api = (url) =>
      envelope(url, [
        {
          cve: 'CVE-2021-44228',
          epss: '0.999990000',
          percentile: '1.000000000',
          date: '2026-10-17',
        },
      ]);
    metadata = (url) => {
      if (url.pathname === '/epss_scores-current.csv.gz')
        return new Response(
          '#model_version:v2026.06.15,score_date:2026-10-18T12:03:10Z\ncve,epss,percentile\n',
        );
      if (url.pathname === '/epss_scores-2026-10-17.csv.gz')
        return new Response(
          '#model_version:v2026.06.15,score_date:2026-10-17T12:00:22Z\ncve,epss,percentile\n',
        );
      throw new Error(`Unexpected header: ${url.pathname}`);
    };
    const expectedMeta = {
      status: 'verified',
      sourceUrl: 'https://epss.empiricalsecurity.com/epss_scores-2026-10-17.csv.gz',
      scoreDate: '2026-10-17',
      modelVersion: 'v2026.06.15',
    };
    const scoresRes = await runToolContract(epssGetScores, { cves: ['CVE-2021-44228'] });
    expect(success(scoresRes, epssGetScores.output).provenance.modelMetadata).toEqual(expectedMeta);
    expect(enriched(scoresRes).notice).toBeUndefined();
    const tsRes = await runToolContract(epssGetTimeseries, { cves: ['CVE-2021-44228'] });
    expect(success(tsRes, epssGetTimeseries.output).provenance.modelMetadata).toEqual(expectedMeta);
    expect(enriched(tsRes).notice).toBeUndefined();
    const prioRes = await runToolContract(epssPrioritizeCves, {
      cves: [{ cve: 'CVE-2021-44228', cvssBaseScore: 10 }],
    });
    expect(success(prioRes, epssPrioritizeCves.output).provenance.modelMetadata).toEqual(
      expectedMeta,
    );
    expect(enriched(prioRes).notice).toBeUndefined();
    const threshRes = await runToolContract(epssQueryThreshold, { minEpss: 0.9 });
    expect(success(threshRes, epssQueryThreshold.output).provenance.modelMetadata).toEqual(
      expectedMeta,
    );
    expect(enriched(threshRes).notice).toBeUndefined();
    // All four tools shared the cached current + dated headers: only 2 header fetches total!
    expect(headerCalls.map((u) => u.pathname)).toEqual([
      '/epss_scores-current.csv.gz',
      '/epss_scores-2026-10-17.csv.gz',
    ]);
  });
});
