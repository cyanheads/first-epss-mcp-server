/**
 * @fileoverview Live CVE identifier year bounds, independent of the score date.
 * @module services/epss/year
 */
import { localValidationError } from './errors.js';

/** FIRST can score CVEs assigned to the following year before UTC rollover. */
export function validateYear(year: number): void {
  const maxYear = new Date().getUTCFullYear() + 1;
  if (!Number.isInteger(year) || year < 1999 || year > maxYear)
    throw localValidationError('Year must be from 1999 through the current UTC year plus one.', {
      reason: 'invalid_year',
      recovery: { hint: `Use an integer CVE year from 1999 through ${maxYear}.` },
    });
}
