/**
 * @fileoverview Exact-calendar history comparisons and model-boundary policy.
 * @module mcp-server/tools/history
 */
import {
  FIRST_SCORE_DATE,
  MODEL_SCHEDULE_VERIFIED_AT,
  MODEL_TRANSITIONS,
  type RawTimeseriesItem,
  shiftDate,
} from '../../services/epss/index.js';
import type { HistoryRange, Score } from '../../services/epss/types.js';

function sample(observed: Score[], interval: HistoryRange['interval'] | undefined) {
  if (!interval || interval === 'day') return observed;
  const buckets = new Map<string, Score>();
  for (const score of observed) {
    // Monday's UTC date identifies the ISO week even across a year boundary.
    const key =
      interval === 'month'
        ? score.date.slice(0, 7)
        : shiftDate(score.date, -((new Date(score.date).getUTCDay() + 6) % 7));
    buckets.set(key, score);
  }
  return [...buckets.values()];
}

/** Derive history without interpolating missing observations or attributing causality. */
export function deriveHistory(
  item: RawTimeseriesItem,
  coverageThrough: string = MODEL_SCHEDULE_VERIFIED_AT,
  range?: HistoryRange,
) {
  const { current, series } = item;
  const byDate = new Map(series.map((score) => [score.date, score]));
  const thirtyDate = shiftDate(current.date, -30);
  const observed = series.toSorted((a, b) => a.date.localeCompare(b.date));
  const first = observed[0];
  const last = observed.at(-1);
  const start = first?.date ?? current.date;
  const anchor = range?.anchorDate ?? current.date;
  const missingDates: string[] = [];
  for (let day = range ? start : thirtyDate; day < anchor; day = shiftDate(day, 1)) {
    if (day !== current.date && !byDate.has(day)) missingDates.push(day);
  }
  const boundaries = MODEL_TRANSITIONS.flatMap<{
    date: string;
    fromModel: string;
    toModel: string;
  }>((model, i) => {
    const previous = MODEL_TRANSITIONS[i - 1];
    return previous && model.date > start && model.date <= current.date
      ? [{ date: model.date, fromModel: previous.label, toModel: model.label }]
      : [];
  });
  // A verified intervening version can establish a change even if the endpoints agree.
  const earlier = observed.findLast(
    (score) =>
      score.modelVersionSource === 'csv_header' && score.modelVersion !== current.modelVersion,
  );
  const modelChange =
    earlier?.modelVersion && current.modelVersionSource === 'csv_header' && current.modelVersion
      ? {
          earlierDate: earlier.date,
          earlierVersion: earlier.modelVersion,
          laterDate: current.date,
          laterVersion: current.modelVersion,
        }
      : undefined;
  const adjacent = modelChange && shiftDate(modelChange.earlierDate, 1) === current.date;
  if (modelChange && adjacent && !boundaries.some((boundary) => boundary.date === current.date))
    boundaries.push({
      date: modelChange.laterDate,
      fromModel: modelChange.earlierVersion,
      toModel: modelChange.laterVersion,
    });
  const verifiedPair =
    first?.modelVersionSource === 'csv_header' &&
    current.modelVersionSource === 'csv_header' &&
    shiftDate(start, 1) === current.date;
  const coverageIncomplete =
    start < current.date && current.date > coverageThrough && !verifiedPair;
  const sevenDate = shiftDate(current.date, -7);
  const previousAnchorDate = range ? range.previousAnchorDate : shiftDate(thirtyDate, -1);
  const seven = byDate.get(sevenDate);
  const thirty = byDate.get(thirtyDate);
  const baselines = [
    { days: 7, date: sevenDate, score: seven },
    { days: 30, date: thirtyDate, score: thirty },
  ];
  const deltaComparisons = baselines.flatMap(({ days, date, score }) =>
    score
      ? [
          {
            days,
            baselineDate: date,
            endpointDate: current.date,
            crossesModelBoundary:
              boundaries.some((boundary) => boundary.date > date) ||
              (modelChange !== undefined && date <= modelChange.earlierDate),
          },
        ]
      : [],
  );
  const peak = Math.max(current.epss, ...series.map((score) => score.epss));
  return {
    current,
    series: sample(observed, range?.interval),
    ...(current.date !== anchor ? { anchorUnscored: true as const } : {}),
    requestedWindow: {
      startDate: range?.coveredFrom ?? thirtyDate,
      endDate: shiftDate(anchor, -1),
    },
    ...(previousAnchorDate && previousAnchorDate >= FIRST_SCORE_DATE ? { previousAnchorDate } : {}),
    ...(first && last
      ? {
          observedWindow: {
            startDate: first.date,
            endDate: last.date,
            observationCount: observed.length,
          },
        }
      : {}),
    missingDates,
    ...(seven ? { delta7d: Number((current.epss - seven.epss).toFixed(9)) } : {}),
    ...(thirty ? { delta30d: Number((current.epss - thirty.epss).toFixed(9)) } : {}),
    unavailableDeltas: baselines.filter(({ score }) => !score).map(({ days }) => days),
    deltaComparisons,
    peak: {
      epss: peak,
      dates: [...series, current]
        .filter((score) => score.epss === peak)
        .map((score) => score.date)
        .sort(),
    },
    modelBoundariesCrossed: boundaries,
    modelBoundaryCoverageThrough: coverageThrough,
    ...(coverageIncomplete ? { modelBoundaryCoverageIncomplete: true as const } : {}),
    ...(modelChange && !adjacent ? { modelBoundaryEvidence: modelChange } : {}),
  };
}
