/**
 * @fileoverview Daily EPSS history with exact-date comparisons.
 * @module mcp-server/tools/definitions/epss-get-timeseries.tool
 */
import { tool, z } from '@cyanheads/mcp-ts-core';
import { JsonRpcErrorCode } from '@cyanheads/mcp-ts-core/errors';
import { getEpssService } from '../../../services/epss/index.js';
import { accountingText, provenanceText, scoresText } from '../format.js';
import { deriveHistory } from '../history.js';
import {
  accountingShape,
  batchOffsetSchema,
  cvesSchema,
  dateSchema,
  finalizeBatch,
  noticeEnrichment,
  scoreSchema,
} from '../schemas.js';

const windowShape = {
  startDate: z.string().describe('First calendar date in the window.'),
  endDate: z.string().describe('Last calendar date in the window.'),
};
const intervalSchema = z.enum(['day', 'week', 'month']);
/** Retrieve anchors and preceding observations without interpolation. */
export const epssGetTimeseries = tool('epss_get_timeseries', {
  description:
    'Retrieve an EPSS anchor and up to 30 preceding daily observations for up to 50 unique CVEs from batchOffset. Supply startDate for a longer or shorter range, bounded to 40 API requests. Continue earlier history using previousAnchorDate and resume CVE batches with nextBatchOffset, the original cves and the same anchor date. Each processed entry is returned and deferredCves lists every unqueried entry. Exact 7-day and 30-day deltas require calendar baselines. Gaps remain unknown and model changes do not explain score movement.',
  annotations: { readOnlyHint: true, idempotentHint: true, openWorldHint: true },
  input: z.object({
    cves: cvesSchema,
    date: dateSchema,
    batchOffset: batchOffsetSchema,
    startDate: dateSchema.describe(
      'Inclusive UTC date YYYY-MM-DD from 2021-04-14, strictly before date or the latest available anchor. Omit for a single window.',
    ),
    interval: intervalSchema
      .optional()
      .describe(
        'With startDate, retain the last preceding observation per UTC day (default), ISO week or calendar month. Ignored without startDate.',
      ),
  }),
  output: z.object({
    range: z
      .object({
        startDate: z.string().describe('Inclusive requested start date.'),
        anchorDate: z
          .string()
          .describe('Requested or latest snapshot date, including when some CVEs were unscored.'),
        coveredFrom: z.string().describe('Earliest day examined for the whole batch on this page.'),
        interval: intervalSchema.describe('Applied calendar sampling period.'),
        previousAnchorDate: z
          .string()
          .optional()
          .describe(
            'Next unexamined day. Resume with this date and the same cves, batchOffset, startDate and interval. For a single remaining date omit startDate and interval and use only current.',
          ),
      })
      .optional()
      .describe('Coverage and continuation for an explicit range, including pages without scores.'),
    items: z
      .array(
        z
          .object({
            current: scoreSchema.describe(
              'Newest observed score on this page, separate from preceding history. Deltas use this date.',
            ),
            anchorUnscored: z
              .literal(true)
              .optional()
              .describe(
                'FIRST returned no score for the CVE at range.anchorDate. The current score is from an earlier day.',
              ),
            series: z
              .array(scoreSchema)
              .describe(
                'Available preceding observations in ascending date order; excludes anchor.',
              ),
            requestedWindow: z
              .object(windowShape)
              .describe(
                'Days checked before the requested anchor, starting at range.coveredFrom or 30 days before the anchor.',
              ),
            previousAnchorDate: z
              .string()
              .optional()
              .describe(
                'Day before the covered window when history remains. Snapshot availability is not guaranteed.',
              ),
            observedWindow: z
              .object({
                ...windowShape,
                observationCount: z
                  .number()
                  .int()
                  .describe('Number of preceding observations before sampling.'),
              })
              .optional()
              .describe('Extent and count of preceding data; absent when no observations exist.'),
            missingDates: z
              .array(z.string().describe('Missing expected calendar date.'))
              .describe(
                'Gaps in the preceding window. For ranges, dates before the earliest observation returned no observations and are omitted from this list.',
              ),
            delta7d: z
              .number()
              .optional()
              .describe('Anchor EPSS minus exact seven-day baseline, in probability units.'),
            delta30d: z
              .number()
              .optional()
              .describe('Anchor EPSS minus exact thirty-day baseline, in probability units.'),
            unavailableDeltas: z
              .array(z.number().describe('Unavailable baseline day distance, 7 or 30.'))
              .describe('Comparisons without exact-date baselines.'),
            deltaComparisons: z
              .array(
                z
                  .object({
                    days: z.number().describe('Comparison day distance.'),
                    baselineDate: z.string().describe('Exact baseline date.'),
                    endpointDate: z.string().describe('Anchor endpoint date.'),
                    crossesModelBoundary: z
                      .boolean()
                      .describe(
                        'The comparison contains a dated transition or an interval with differing verified versions. False means no change was established.',
                      ),
                  })
                  .describe('One exact-date comparison.'),
              )
              .describe('Available exact-date comparison provenance.'),
            peak: z
              .object({
                epss: z.number().describe('0–1 peak EPSS across anchor and observations.'),
                dates: z
                  .array(z.string().describe('Date tied for peak EPSS.'))
                  .describe('All tied peak dates, ascending.'),
              })
              .describe('Observed peak without inferring missing dates.'),
            modelBoundariesCrossed: z
              .array(
                z
                  .object({
                    date: z.string().describe('Model publishing transition date.'),
                    fromModel: z.string().describe('Preceding model label or verified version.'),
                    toModel: z.string().describe('New model label or verified version.'),
                  })
                  .describe('Exact transition from the schedule or adjacent verified headers.'),
              )
              .describe('Transitions strictly after earliest observed date through anchor.'),
            modelBoundaryCoverageThrough: z
              .string()
              .describe(
                'Inferred schedule coverage through the published cutoff or a confirming anchor header. This assumes no unreported model change and rollback.',
              ),
            modelBoundaryCoverageIncomplete: z
              .literal(true)
              .optional()
              .describe('Part of the observed interval lacks day-by-day model boundary coverage.'),
            modelBoundaryEvidence: z
              .object({
                earlierDate: z.string().describe('Earlier date with a verified CSV header.'),
                earlierVersion: z.string().describe('Model version verified on the earlier date.'),
                laterDate: z.string().describe('Later date with a verified CSV header.'),
                laterVersion: z.string().describe('Model version verified on the later date.'),
              })
              .optional()
              .describe(
                'The latest verified earlier observation with a different model establishes a change by the endpoint, with exact timing unknown.',
              ),
          })
          .describe('One anchor and its derived history.'),
      )
      .describe('Derived trajectories ordered by anchor EPSS descending then CVE.'),
    ...accountingShape,
  }),
  enrichment: noticeEnrichment,
  errors: [
    {
      reason: 'invalid_history_range',
      code: JsonRpcErrorCode.ValidationError,
      thrownBy: 'service',
      retryable: false,
      when: 'startDate is on or after the explicit or latest anchor.',
      recovery: 'Use startDate before the returned anchor date, or omit startDate for one window.',
    },
    {
      reason: 'snapshot_unavailable',
      code: JsonRpcErrorCode.ValidationError,
      thrownBy: 'service',
      when: 'FIRST identifies the requested dated snapshot as unavailable.',
      retryable: false,
      recovery: 'Call the same tool with another date or omit date for latest available data.',
    },
    {
      reason: 'upstream_shape',
      code: JsonRpcErrorCode.SerializationError,
      thrownBy: 'service',
      when: 'The envelope, snapshots or history dates contain invalid or contradictory data.',
      retryable: false,
      recovery:
        "Retry the same tool call once; if it persists, call epss_list_reference with topic='coverage' and do not interpret the response as missing scores.",
    },
  ],
  async handler(input, ctx) {
    const { notices, items, coverageThrough, ...result } = await getEpssService().getTimeseries(
      {
        cves: input.cves,
        batchOffset: input.batchOffset,
        ...(input.date === undefined ? {} : { date: input.date }),
        ...(input.startDate === undefined ? {} : { startDate: input.startDate }),
        ...(input.interval === undefined ? {} : { interval: input.interval }),
      },
      ctx,
    );
    return finalizeBatch(
      { ...result, items: items.map((item) => deriveHistory(item, coverageThrough, result.range)) },
      input.batchOffset,
      notices,
      ctx,
    );
  },
  format(result) {
    const range = result.range;
    return [
      {
        type: 'text',
        text: [
          ...(range
            ? [
                `Range: ${range.startDate} through ${range.anchorDate}. Covered from ${range.coveredFrom}. Interval: ${range.interval}. Earlier covered days before the first observation have no returned score.`,
                ...(range.previousAnchorDate
                  ? [
                      range.previousAnchorDate === range.startDate
                        ? `Previous anchor date: ${range.previousAnchorDate}. For this last day call epss_get_timeseries with the same cves and batchOffset, date=${range.previousAnchorDate}, omitting startDate and interval. Use only current.`
                        : `Previous anchor date: ${range.previousAnchorDate}. Continue epss_get_timeseries with date=${range.previousAnchorDate} and the same cves, batchOffset, startDate and interval.`,
                    ]
                  : []),
              ]
            : []),
          ...result.items.map((item) =>
            [
              `## ${item.current.cve}`,
              item.anchorUnscored ? 'Requested anchor unscored. Latest observed score:' : 'Anchor:',
              scoresText([item.current]),
              'Preceding series:',
              scoresText(item.series),
              `Requested window: ${item.requestedWindow.startDate} through ${item.requestedWindow.endDate}`,
              ...(item.previousAnchorDate && item.previousAnchorDate !== range?.previousAnchorDate
                ? [
                    `Previous anchor date: ${item.previousAnchorDate}. Call epss_get_timeseries with ${JSON.stringify({ cves: [item.current.cve], date: item.previousAnchorDate })} for the preceding window; its snapshot may be unavailable.`,
                  ]
                : []),
              item.observedWindow
                ? `Observed window: ${item.observedWindow.startDate} through ${item.observedWindow.endDate}; observation count: ${item.observedWindow.observationCount}`
                : 'Observed window: unavailable',
              `Missing dates: ${item.missingDates.join(', ') || 'none'}`,
              `delta7d: ${item.delta7d ?? 'unavailable'}; delta30d: ${item.delta30d ?? 'unavailable'}; unavailable deltas (days): ${item.unavailableDeltas.join(', ') || 'none'}`,
              'Delta comparisons:',
              ...item.deltaComparisons.map(
                (c) =>
                  `- ${c.days} days; baseline date: ${c.baselineDate}; endpoint date: ${c.endpointDate}; crosses model boundary: ${c.crossesModelBoundary}`,
              ),
              `Peak EPSS: ${item.peak.epss}; dates: ${item.peak.dates.join(', ')}`,
              'Model boundaries crossed:',
              ...item.modelBoundariesCrossed.map(
                (b) => `- ${b.date}: ${b.fromModel} → ${b.toModel}`,
              ),
              ...(item.modelBoundaryEvidence
                ? [
                    `Model version changed between ${item.modelBoundaryEvidence.earlierDate} (${item.modelBoundaryEvidence.earlierVersion}) and ${item.modelBoundaryEvidence.laterDate} (${item.modelBoundaryEvidence.laterVersion}). The headers do not establish the transition date.`,
                  ]
                : []),
              ...(item.modelBoundaryCoverageIncomplete
                ? [
                    'Boundary coverage is incomplete for this observed interval. A comparison with no established change may still cross one.',
                  ]
                : []),
              `Model boundary coverage through: ${item.modelBoundaryCoverageThrough}. A boundary does not establish why a score changed.`,
            ].join('\n'),
          ),
          accountingText(result, 'epss_get_timeseries'),
          provenanceText(result.provenance),
        ].join('\n\n'),
      },
    ];
  },
});
