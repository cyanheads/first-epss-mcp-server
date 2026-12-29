/**
 * @fileoverview Discover EPSS changes across two complete daily files.
 * @module mcp-server/tools/definitions/epss-find-movers.tool
 */
import { tool, z } from '@cyanheads/mcp-ts-core';
import { JsonRpcErrorCode } from '@cyanheads/mcp-ts-core/errors';
import { findMovers } from '../../../services/epss/movers.js';
import { dateSchema, noticeEnrichment, probabilitySchema } from '../schemas.js';

const direction = z.enum(['up', 'down', 'both']);
const year = z
  .number()
  .int()
  .min(1999)
  .optional()
  .describe('Exact CVE year, 1999 through next UTC year.');
const row = z
  .object({
    cve: z.string().describe('CVE present on both dates.'),
    earlierEpss: z.string().describe('Earlier probability as published.'),
    laterEpss: z.string().describe('Later probability as published.'),
    earlierPercentile: z.string().optional().describe('Earlier population rank when published.'),
    laterPercentile: z.string().optional().describe('Later population rank when published.'),
    change: z.string().describe('Exact signed probability change, later minus earlier.'),
  })
  .describe('Score pair and exact signed change for one shared CVE.');

/** Rank shared CVEs by absolute probability change before paging. */
export const epssFindMovers = tool('epss_find_movers', {
  title: 'Find EPSS movers',
  description:
    'Compare two complete FIRST daily files without supplying CVE IDs. Rank shared CVEs by absolute EPSS probability change descending, then CVE ascending. Scores, percentiles and signed changes are decimal strings to preserve precision. Added and dropped CVEs never receive assumed scores. Continue with the returned date, unchanged filters and nextOffset as offset. A model change can affect scores without new vulnerability evidence.',
  annotations: { readOnlyHint: true, idempotentHint: true, openWorldHint: true },
  input: z.object({
    date: dateSchema,
    days: z
      .number()
      .int()
      .min(1)
      .max(365)
      .default(7)
      .describe(
        'Calendar days before date for the earlier snapshot, within coverage from 2021-04-14.',
      ),
    minChange: probabilitySchema
      .default(0.1)
      .describe(
        'Inclusive absolute probability change. Zero includes unchanged CVEs only for both directions.',
      ),
    direction: direction
      .default('both')
      .describe('Select increases, decreases or both directions.'),
    year,
    limit: z
      .number()
      .int()
      .positive()
      .default(25)
      .describe('Matches per page. Values above 10000 are clamped with a notice.'),
    offset: z
      .number()
      .int()
      .nonnegative()
      .default(0)
      .describe('Zero-based offset into the ranked matches.'),
  }),
  output: z.object({
    movers: z.array(row).describe('Page in descending absolute change and ascending CVE order.'),
    earlierDate: z.string().describe('Earlier UTC score date.'),
    date: z.string().describe('Later UTC score date to retain for continuation.'),
    earlierModelVersion: z
      .string()
      .optional()
      .describe('Model in the earlier file header, if published.'),
    modelVersion: z.string().optional().describe('Model in the later file header, if published.'),
    modelComparison: z
      .enum(['same', 'different', 'unknown'])
      .describe('Comparison of endpoint versions only, unknown if either is absent.'),
    comparedCount: z.number().int().describe('CVEs in both files after year filtering.'),
    addedCount: z.number().int().describe('CVEs only in the later file after year filtering.'),
    droppedCount: z.number().int().describe('CVEs only in the earlier file after year filtering.'),
    totalCount: z
      .number()
      .int()
      .describe('All shared CVEs satisfying year, direction and magnitude filters.'),
    days: z.number().int().describe('Calendar days between scores.'),
    minChange: probabilitySchema.describe('Inclusive absolute change threshold.'),
    direction: direction.describe('Applied direction filter.'),
    year,
    limit: z.number().int().describe('Applied match limit.'),
    offset: z.number().int().describe('Starting match offset.'),
    nextOffset: z.number().int().optional().describe('Next match offset when more matches remain.'),
    attribution: z.string().describe('EPSS publisher and score generator.'),
  }),
  enrichment: noticeEnrichment,
  errors: [
    {
      reason: 'invalid_year',
      code: JsonRpcErrorCode.ValidationError,
      thrownBy: 'service',
      when: 'The CVE year exceeds next UTC year.',
      retryable: false,
      recovery: 'Use an integer CVE year from 1999 through next UTC year.',
    },
    {
      reason: 'invalid_history_range',
      code: JsonRpcErrorCode.ValidationError,
      thrownBy: 'service',
      when: 'The earlier date precedes FIRST coverage.',
      retryable: false,
      recovery: 'Choose a later date or reduce days so the earlier date is on or after 2021-04-14.',
    },
    {
      reason: 'snapshot_unavailable',
      code: JsonRpcErrorCode.ValidationError,
      thrownBy: 'service',
      when: 'A dated score file returns HTTP 403 or 404.',
      retryable: false,
      recovery: 'Choose date and days so that FIRST publishes both daily files.',
    },
    {
      reason: 'upstream_shape',
      code: JsonRpcErrorCode.SerializationError,
      thrownBy: 'service',
      when: 'A daily file is invalid or inconsistent.',
      retryable: false,
      recovery:
        "Retry the same tool call once; if it persists, call epss_list_reference with topic='coverage' and do not interpret the response as missing scores.",
    },
  ],
  async handler(input, ctx) {
    const limit = Math.min(input.limit, 10000);
    const result = await findMovers({ ...input, limit }, ctx);
    const notices = [];
    if (limit !== input.limit)
      notices.push(`Requested limit ${input.limit}, applied limit ${limit}.`);
    if (result.modelComparison === 'different')
      notices.push(
        'The scoring models differ. Changes alone do not establish new vulnerability evidence.',
      );
    if (result.modelComparison === 'unknown')
      notices.push(
        'At least one file lacks a model version. Whether endpoint models differ is unknown.',
      );
    if (result.nextOffset !== undefined)
      notices.push(
        `Call epss_find_movers with the same filters and limit, date=${result.date}, offset=${result.nextOffset}.`,
      );
    else if (!result.totalCount)
      notices.push('No shared CVEs match. Broaden the filters or choose different dates.');
    else if (!result.movers.length)
      notices.push('Pagination complete. Use an earlier offset to inspect matches.');
    if (notices.length) ctx.enrich.notice(notices.join('\n'));
    return result;
  },
  format(result) {
    return [
      {
        type: 'text',
        text: [
          result.attribution,
          `Earlier: ${result.earlierDate} (${result.earlierModelVersion ?? 'unavailable'}). Later: ${result.date} (${result.modelVersion ?? 'unavailable'}). Model comparison: ${result.modelComparison}.`,
          `days: ${result.days}, minChange: ${result.minChange}, direction: ${result.direction}, year: ${result.year ?? 'all'}`,
          `Compared: ${result.comparedCount}, added: ${result.addedCount}, dropped: ${result.droppedCount}, total matches: ${result.totalCount}`,
          `limit: ${result.limit}, offset: ${result.offset}, nextOffset: ${result.nextOffset ?? 'none'}`,
          [
            '| CVE | Earlier EPSS | Later EPSS | Change | Earlier percentile | Later percentile |',
            '|---|---:|---:|---:|---:|---:|',
            ...result.movers.map(
              (m) =>
                `| ${m.cve} | ${m.earlierEpss} | ${m.laterEpss} | ${m.change} | ${m.earlierPercentile ?? 'unavailable'} | ${m.laterPercentile ?? 'unavailable'} |`,
            ),
          ].join('\n'),
        ].join('\n\n'),
      },
    ];
  },
});
