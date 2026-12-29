/**
 * @fileoverview Registered FIRST EPSS tool surface.
 * @module mcp-server/tools/definitions
 */
import { epssFindMovers } from './epss-find-movers.tool.js';
import { epssGetScores } from './epss-get-scores.tool.js';
import { epssGetTimeseries } from './epss-get-timeseries.tool.js';
import { epssListReference } from './epss-list-reference.tool.js';
import { epssPrioritizeCves } from './epss-prioritize-cves.tool.js';
import { epssQueryThreshold } from './epss-query-threshold.tool.js';

export {
  epssFindMovers,
  epssGetScores,
  epssGetTimeseries,
  epssListReference,
  epssPrioritizeCves,
  epssQueryThreshold,
};
/** All callable EPSS tools. */
export const allToolDefinitions = [
  epssGetScores,
  epssGetTimeseries,
  epssQueryThreshold,
  epssFindMovers,
  epssPrioritizeCves,
  epssListReference,
];
