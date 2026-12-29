---
name: first-epss-guide
description: Use the epss_* tools for FIRST EPSS triage, score history, threshold searches and changes between daily snapshots. Covers when to consult NVD or KEV, how to resume a partial range, how to avoid losing tied scores across pages, and when a model change limits what movement can tell you.
license: Apache-2.0
metadata:
  author: cyanheads
  version: "1.3"
---

## Scope

EPSS is a likelihood forecast and nothing else. No epss_* tool retrieves CVSS (epss_prioritize_cves only echoes the value the caller supplies), CVE descriptions, affected products, vendors, or known-exploited status, and epss_query_threshold has no product, vendor, or keyword filter.

- **Product- or vendor-scoped questions** ("high-EPSS Apache CVEs") start at an NVD/CPE source such as nist-nvd-mcp-server: resolve the CVE IDs there, then score them here.
- **"Is it being exploited?"** is a question for CISA KEV, which cisa-cybersecurity-mcp-server covers. A score near 1 is still a forecast and a KEV listing is evidence, so report the two separately.
- **Severity** comes from the scanner export or an NVD source. epss_prioritize_cves uses only the CVSS base score the caller passes in.

## Where each value comes from

| Value | Source | Notes |
|:---|:---|:---|
| Score date | each row's `date`; `provenance.scoreDates` | Omitting `date` returns the latest published day, which can be the previous UTC day. Read `date` before calling anything "today's score". |
| `nextBatchOffset` | previous batch response | Present only while work remains. |
| `pagination.nextOffset` | previous epss_query_threshold response | A candidate position, not a count of matches. |
| `previousAnchorDate` | each default epss_get_timeseries item | Anchor for the adjacent earlier window. |
| `range.previousAnchorDate` | epss_get_timeseries with a start date | Next unexamined date for this CVE batch. |
| `nextOffset` | epss_find_movers response | Position among changes that meet the filters. Keep the returned `date`. |
| `modelVersion`, `modelVersionSource` | API score rows | `csv_header` is verified, `published_schedule` is inferred, `unavailable` is unknown. |

## Gates

**Before submitting a batch**

1. **Collapse to unique CVEs first.** The 5,000-entry ceiling counts submitted entries, duplicates included, so per-host scanner rows can exceed it even when the unique set is small.
2. **Use one severity per CVE.** `epss_prioritize_cves` checks the entire submission for conflicting values, including a supplied score paired with an omitted one. Resolve each group in the `conflicting_cvss` recovery hint before resubmitting. `null` denotes an omitted score, and row positions are zero-based in the original `cves` array. Scored CVEs without caller severity land in `epssOnly`.
3. **Don't ask for a date that hasn't been published.** That includes today's UTC date before FIRST publishes it, which fails with `snapshot_unavailable`; a date after today fails argument validation instead. Omit `date` to get the latest available day.

**While paging**

4. **A batch is done when `nextBatchOffset` is absent.** Every processed entry in the current page is returned (up to 500 for scores and prioritization, 50 for timeseries), and `deferredCves` lists every remaining unqueried ID. Pin the next CVE batch to `range.anchorDate` for a range or `provenance.scoreDates[0]` for a single snapshot. If no date comes back, retain an explicit date. An undated lookup with no returned date cannot pin a snapshot.
5. **A year-filtered search is done when `hasMore` is false.** The first pages can have no exact-year matches because FIRST's candidate search also matches those digits elsewhere in the ID. When `nextOffset` is present, keep the filters and applied `limit` (default 100, max 10,000). Use the returned score date unless the query uses `addedWithinDays` (gate 8).

**Before drawing a conclusion**

6. **Treat a missing score as unknown, never zero.** EPSS v1 snapshots from 2021-04-14 through 2022-02-03 cover CVE IDs from 2017 onward. If a pre-2017 CVE is `not_returned` on a v1 date, retry on or after 2022-02-04, when v2 began publishing. Otherwise check the CVE record. An ID can be new, rejected or nonexistent. Try an earlier date for a dropped CVE. If scoring started after a requested snapshot, try a later date or omit it.
7. **Choose the order before paging.** Default EPSS ranking is useful for a shortlist. FIRST can repeat or omit tied CVEs across ranked pages, even with a fixed date. For a complete walk, start at offset zero with `sort: "cve"` and keep that order. Deduplicating ranked pages cannot recover missing IDs.
8. **Omit `date` on every `addedWithinDays` page.** The combination fails with `invalid_filter_combination`. Continue with the same filters, applied `limit`, and `nextOffset` as `offset`, including after an empty exact-year page. Candidates can shift between calls as the live dataset changes.
9. **Check model boundaries before explaining score movement.** If `crossesModelBoundary` is true, use `modelBoundariesCrossed` for the exact transition date or `modelBoundaryEvidence` for the interval. A transition can affect scores. Check the percentile series too, since the score and the rank can move differently.
10. **Check how model coverage was established.** History can extend `published_schedule` inference through a matching verified anchor. That assumes no unreported switch and rollback. A `csv_header` verifies only its own date. Preserve uncertainty where `modelBoundaryCoverageIncomplete` is present.
11. **Compare `modelVersion` before comparing scores from two dates.** If the versions differ, the difference mixes model change with any real movement. Report it that way, not as a trend.

## Workflows

### Triage a CVE list or scanner export

1. Reduce the export to unique CVEs with one CVSS base score each, using the scanner's value or an NVD source.
2. Call epss_prioritize_cves without `date`, then keep going until `nextBatchOffset` is absent (gate 4).
3. Merge the tiers across pages. Resubmit any `epssOnly` CVEs once their severity is known. List `unscoredCves` separately as unknown.
4. Report the score date and the applied `thresholds` alongside the tiers.

### Explain how a CVE's likelihood changed

1. Call epss_get_timeseries with the end date, or omit `date` for the latest snapshot. Supply `startDate` for a range. Weekly and monthly samples show the last observation in each period, so a reported daily peak can be absent from `series`.
2. For a partial range, keep the same CVE batch, `startDate` and `interval`, and use `range.previousAnchorDate` as `date`. If it equals `startDate`, omit `startDate` and `interval` and use only `current` for that last day. For default windows use the item's `previousAnchorDate`. If a suggested snapshot is unavailable, record the gap and step back a day within the range.
3. Check `current.date` before reporting a change. A dropped CVE may have only an earlier score. Merge partial pages by CVE and date. Keep the latest observation per calendar bucket and compare page peaks, including ties. Don't interpolate missing `delta7d` or `delta30d`.
4. Apply gates 9–11 before attributing the change to anything.

### Compare two snapshots without a CVE list

Use epss_find_movers for endpoint changes and epss_get_timeseries for the path between them. Check both dates and `modelComparison` before interpreting a move. A CVE present on only one date counts as added or dropped and has no comparable change. Keep the returned later date and filters when paging. Read the decimal strings numerically. A change of 0.1 is ten percentage points.

### Find candidates

- **High likelihood now:** a `minEpss` or `minPercentile` bound. Use ranked order for a shortlist or ID order for a complete set (gate 7).
- **Newly added to EPSS:** `addedWithinDays` with no `date` (gate 8).
- **One CVE year:** `year` plus a score bound, paged until `hasMore` is false (gate 5).
