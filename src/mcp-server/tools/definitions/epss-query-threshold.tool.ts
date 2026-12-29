/**
 * @fileoverview Inclusive FIRST EPSS discovery with candidate pagination.
 * @module mcp-server/tools/definitions/epss-query-threshold.tool
 */
import { type ContentBlock, tool, z } from '@cyanheads/mcp-ts-core';
import { JsonRpcErrorCode } from '@cyanheads/mcp-ts-core/errors';
import { getEpssService, type ThresholdResult } from '../../../services/epss/index.js';
import { provenanceText, scoresText } from '../format.js';
import {
  dateSchema,
  noticeEnrichment,
  probabilitySchema,
  provenanceSchema,
  scoreSchema,
} from '../schemas.js';

const sortSchema = z.enum(['epss', 'cve']);
const filterShape = {
  minEpss: probabilitySchema.optional().describe('Inclusive minimum EPSS probability.'),
  maxEpss: probabilitySchema.optional().describe('Inclusive maximum EPSS probability.'),
  minPercentile: probabilitySchema
    .optional()
    .describe('Inclusive minimum population percentile rank.'),
  maxPercentile: probabilitySchema
    .optional()
    .describe('Inclusive maximum population percentile rank.'),
  year: z
    .number()
    .int()
    .min(1999)
    .optional()
    .describe(
      'Exact CVE year from 1999 through the current UTC year plus one. Candidate pages may contain no matches.',
    ),
  addedWithinDays: z
    .number()
    .int()
    .min(1)
    .max(100000)
    .optional()
    .describe(
      'Dataset-addition recency relative to upstream present. Omit date, including on continuation pages.',
    ),
  date: dateSchema,
};

/** Discover one candidate page; exact-year totals remain unknown. */
export const epssQueryThreshold = tool('epss_query_threshold', {
  description:
    'Discover CVEs using inclusive EPSS or percentile bounds, CVE year or dataset-addition recency. Filters intersect and at least one is required. Highest EPSS comes first by default. Ties can repeat or omit CVEs across ranked pages, so use sort="cve" from offset 0 for exhaustive walks. Each page returns all distinct matches from the examined candidates (default 100, max 10000). Year filtering can return an empty page with nextOffset. candidateTotal counts candidates before year filtering. Continue with the same sort, filters, applied limit and nextOffset (offset + examinedCount). Pin the returned score date except with addedWithinDays, which requires omitting date on every page and can shift as the live dataset changes.',
  annotations: { readOnlyHint: true, idempotentHint: true, openWorldHint: true },
  input: z.object({
    ...filterShape,
    sort: sortSchema
      .default('epss')
      .describe(
        'Candidate order. Use epss for descending probability or cve for exhaustive ID-order paging.',
      ),
    limit: z
      .number()
      .int()
      .min(1)
      .max(Number.MAX_SAFE_INTEGER)
      .default(100)
      .describe(
        'Requested candidates per page; positive safe integers above 10000 are clamped to 10000 before exact-year filtering.',
      ),
    offset: z
      .number()
      .int()
      .min(0)
      .default(0)
      .describe('Candidate-space offset; use returned nextOffset for continuation.'),
  }),
  output: z.object({
    scores: z.array(scoreSchema).describe('Retained records from this candidate page.'),
    filters: z
      .object({
        ...filterShape,
        sort: sortSchema.describe('Applied candidate order.'),
        limit: z.number().optional().describe('Applied candidate page limit.'),
        offset: z.number().optional().describe('Applied candidate offset.'),
      })
      .describe('Applied filters; combine with provenance scoreDates to pin continuation.'),
    pagination: z
      .object({
        offset: z.number().int().describe('Candidate offset examined.'),
        limit: z.number().int().describe('Candidate page limit.'),
        examinedCount: z
          .number()
          .int()
          .describe('Candidate rows examined before deduplication and year filtering.'),
        returnedCount: z.number().int().describe('Records retained after filtering.'),
        candidateTotal: z.number().int().describe('Exact broad-query candidate count.'),
        total: z
          .number()
          .int()
          .nullable()
          .describe('Exact total without a year filter; null with year.'),
        totalRelation: z.enum(['exact', 'unknown']).describe('Whether total is exact or unknown.'),
        hasMore: z
          .boolean()
          .describe('More candidates exist; not a guarantee of more year matches.'),
        nextOffset: z
          .number()
          .int()
          .optional()
          .describe('Next candidate offset (offset + examinedCount) when hasMore is true.'),
      })
      .describe('Candidate pagination accounting.'),
    provenance: provenanceSchema.describe(
      'Snapshot source and model metadata, including dates from filtered-out candidates.',
    ),
  }),
  enrichment: noticeEnrichment,
  errors: [
    {
      reason: 'invalid_filter_combination',
      code: JsonRpcErrorCode.ValidationError,
      thrownBy: 'service',
      when: 'No qualifying filter is supplied, minimum exceeds maximum, or addedWithinDays is combined with date.',
      retryable: false,
      recovery:
        "Call epss_list_reference with topic='coverage', then call epss_query_threshold with ordered bounds or a year/addition filter.",
    },
    {
      reason: 'invalid_year',
      code: JsonRpcErrorCode.ValidationError,
      thrownBy: 'service',
      when: 'The CVE year exceeds the next UTC calendar year.',
      retryable: false,
      recovery: 'Use an integer CVE year from 1999 through the current UTC year plus one.',
    },
    {
      reason: 'upstream_shape',
      code: JsonRpcErrorCode.SerializationError,
      thrownBy: 'service',
      when: 'The candidate envelope, scores, snapshot or pagination are inconsistent.',
      retryable: false,
      recovery:
        "Retry the same tool call once; if it persists, call epss_list_reference with topic='coverage' and do not interpret the response as missing scores.",
    },
    {
      reason: 'snapshot_unavailable',
      code: JsonRpcErrorCode.ValidationError,
      thrownBy: 'service',
      when: 'FIRST identifies the requested dated snapshot as unavailable.',
      retryable: false,
      recovery: 'Call the same tool with another date or omit date for latest available data.',
    },
  ],
  async handler(input, ctx) {
    const limit = Math.min(input.limit, 10000);
    const { notices, ...result } = await getEpssService().queryThreshold(
      {
        limit,
        sort: input.sort,
        offset: input.offset,
        ...(input.minEpss === undefined ? {} : { minEpss: input.minEpss }),
        ...(input.maxEpss === undefined ? {} : { maxEpss: input.maxEpss }),
        ...(input.minPercentile === undefined ? {} : { minPercentile: input.minPercentile }),
        ...(input.maxPercentile === undefined ? {} : { maxPercentile: input.maxPercentile }),
        ...(input.year === undefined ? {} : { year: input.year }),
        ...(input.addedWithinDays === undefined ? {} : { addedWithinDays: input.addedWithinDays }),
        ...(input.date === undefined ? {} : { date: input.date }),
      },
      ctx,
    );
    if (input.limit !== limit)
      notices.push(`Requested candidate limit ${input.limit}; applied limit ${limit}.`);
    const { nextOffset } = result.pagination;
    if (nextOffset !== undefined) {
      const scoreDate = result.provenance.scoreDates[0];
      notices.push(
        result.filters.addedWithinDays === undefined
          ? `Call epss_query_threshold with the same filters and limit, date=${scoreDate}, offset=${nextOffset}, sort=${result.filters.sort}.`
          : `Call epss_query_threshold with the same filters, limit=${limit} and offset=${nextOffset}; omit date to keep addedWithinDays active. Keep sort=${result.filters.sort}. The live dataset can change between pages.`,
      );
    }
    if (notices.length) ctx.enrich.notice(notices.join('\n'));
    return result;
  },
  format: formatThreshold,
});

function formatThreshold(result: Omit<ThresholdResult, 'notices'>): ContentBlock[] {
  const p = result.pagination;
  const f = result.filters;
  return [
    {
      type: 'text',
      text: [
        scoresText(result.scores),
        '## Applied filters',
        `minEpss: ${f.minEpss ?? 'unset'}; maxEpss: ${f.maxEpss ?? 'unset'}; minPercentile: ${f.minPercentile ?? 'unset'}; maxPercentile: ${f.maxPercentile ?? 'unset'}`,
        `year: ${f.year ?? 'unset'}; addedWithinDays: ${f.addedWithinDays ?? 'unset'}; date: ${f.date ?? 'latest available'}; limit: ${f.limit ?? 100}; offset: ${f.offset ?? 0}; sort: ${f.sort}`,
        '## Candidate pagination',
        `offset: ${p.offset}; limit: ${p.limit}; examinedCount: ${p.examinedCount}; returnedCount: ${p.returnedCount}; candidateTotal: ${p.candidateTotal}; total: ${p.total === null ? 'null' : p.total}; totalRelation: ${p.totalRelation}; hasMore: ${p.hasMore}; nextOffset: ${p.nextOffset ?? 'none'}`,
        provenanceText(result.provenance),
      ].join('\n\n'),
    },
  ];
}
