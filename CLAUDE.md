# Developer Protocol

**Server:** first-epss-mcp-server

**Version:** 0.4.0

**Framework:** [@cyanheads/mcp-ts-core](https://www.npmjs.com/package/@cyanheads/mcp-ts-core) `^0.13.29`

**Engines:** Bun ≥1.5.0, Node ≥24.0.0

Read `node_modules/@cyanheads/mcp-ts-core/CLAUDE.md` first for framework APIs, builders, Context, errors, configuration, and exports. [docs/design.md](docs/design.md) records the server's domain contracts, decisions, and primary-source evidence.

## Scope

Six read-only tools expose FIRST EPSS scores, history by date range, ranked discovery, snapshot comparisons, prioritization with caller-supplied CVSS base severity, and static reference guidance. One published Agent Skill, `skills/first-epss-guide/SKILL.md`, is served as `skill://` resources via `createApp({ skills: 'skills' })`; there are no other resources, prompts, apps, or user-data stores. Every gate and identifier claim in the skill is verified against live behavior — re-check it when tool behavior changes. FIRST is keyless; no server-specific environment variables are required. Standard framework configuration selects stdio or Streamable HTTP and optional HTTP authentication.

Package/install identity is `@cyanheads/first-epss-mcp-server`; registry identity is `io.github.cyanheads/first-epss-mcp-server`. Display/machine identity is `first-epss-mcp-server`, including `createApp()` name/title, plugin names, Docker, and the `.mcpb` filename.

## Core Rules

- **Logic throws, framework catches.** Tool handlers throw on failure; no handler-level `try/catch`. Declare domain errors inline on each definition; service-origin entries use `thrownBy: 'service'`. Use framework error factories when classification matters.
- **Use `ctx.log`** for request-scoped, client-visible logging. Never log raw upstream bodies, secrets, or caller CVE lists.
- **Use `ctx.state`** for tenant-scoped storage if future work needs it. The current integration stores no user data.
- **Secrets in env vars only** — never hardcoded.
- **Cut noise.** No speculative abstractions, fallback facts, or guards for states already ruled out by validated schemas.
- **Preserve unknowns.** Missing EPSS is not zero risk; missing CVSS is not low severity. Probability and percentile are different metrics. Model changes alone do not establish new vulnerability evidence.
- **Preserve bounded work.** Scores/prioritization process 500 unique CVEs; history processes 50; the submission ceiling is 5,000 entries. Return every processed entry and distinct examined match, with complete `deferredCves`. Threshold `limit` defaults to 100 candidates and clamps to 10,000. Range history has a separate 40-request budget and `range.previousAnchorDate` cursor. Snapshot comparisons page by match, with a default of 25 and a maximum of 10,000. Resume with the original submission, returned date, original severity/policy and `nextBatchOffset` as `batchOffset`.
- **Close the loop on issues.** Follow the authorized workflow's issue-update and closure steps, describing the concrete change for future readers.
- **Candidate continuation.** Threshold discovery ranks by EPSS unless `sort: "cve"` selects ID order. It collapses identical ranked repeats and recovers a full repeated page in ID order. It counts raw candidates and sets `nextOffset = offset + examinedCount` when `hasMore` is true. Preserve the actual `examinedCount`; an empty year-filtered page advances across every inspected candidate. Keep every recency page undated; other queries pin to the returned score date.
- **Literal accounting and completion.** Malformed identifiers render as Markdown-escaped JSON string literals to preserve embedded whitespace/control bytes; canonical CVEs stay plain. Exhausted batch/candidate offsets report completion; empty exact-year pages describe only that page. Threshold positive safe-integer limits above 10,000 clamp before the service call and disclose requested/applied values.

## Patterns

Use the real definitions in `src/mcp-server/tools/definitions/` as examples:

| Definition | Pattern |
|:---|:---|
| `epss-get-scores.tool.ts` | Service call, inline error contract, notice enrichment, complete formatted accounting/provenance |
| `epss-get-timeseries.tool.ts` | Exact-date history, missing baselines, model-boundary caveats |
| `epss-query-threshold.tool.ts` | Ranked or exhaustive candidate pagination and exact local CVE-year filtering |
| `epss-find-movers.tool.ts` | Compare complete daily files and page signed changes with decimal precision |
| `epss-prioritize-cves.tool.ts` | Explicit likelihood/severity policy with unknown severity kept separate |
| `epss-list-reference.tool.ts` | Static source-linked reference without network access |

All definitions are exported through `definitions/index.ts` and registered in `src/index.ts`. Setup initializes `EpssService`; teardown disposes the shared request pacer.

## Context and errors

Handlers use `ctx.enrich.notice(text)` for success caveats (a blockquote in `content[]`, the raw text in `structuredContent.notice`) and `ctx.fail(reason)` for declared tool errors. The service threads `ctx.signal` through pacing, retries, body consumption, and model-header reads.

`upstream_shape` means invalid/inconsistent upstream data, never an ordinary missing CVE. `invalid_history_range` covers inverted history dates and comparison dates before coverage. `invalid_year` rejects years beyond the next UTC year. `invalid_filter_combination` rejects absent/inverted query bounds or dated recency queries; `conflicting_cvss` rejects duplicate CVEs with differing severity inputs. Preserve framework timeout, cancellation, rate-limit, and HTTP classifications while projecting only safe error fields. Never expose raw response bodies or causes.

The metadata cache holds public header data only. Snapshot comparisons use a separate cache of at most two parsed files. A failed metadata read can leave usable scores with a notice; caller cancellation and the whole-call deadline still fail the request.

## Structure

| Path | Purpose |
|:---|:---|
| `src/index.ts` | Register six tools; initialize/dispose the service |
| `src/mcp-server/tools/definitions/` | Tool definitions and public registration barrel |
| `src/mcp-server/tools/{format,history,prioritization-conflicts,schemas}.ts` | Text output, exact-date policy, conflict diagnostics, described schemas |
| `src/services/epss/{epss-service,call-deadline,lookup-batch,threshold}.ts` | FIRST requests, pacing, bounded history, attribution and ranked paging |
| `src/services/epss/{movers,snapshot}.ts` | Bounded daily file reads and comparison |
| `src/services/epss/model-header.ts` | Bounded CSV-header reader and public metadata cache |
| `src/services/epss/{normalization,errors,types,index}.ts` | IDs/dates/models, safe errors, service contracts/barrel |
| `tests/` | Tool, service, integration, and bundle-script tests |

## Naming and imports

Files use kebab-case with `.tool.ts` for definitions; tool names use `epss_` snake_case. Cross-module imports use public barrels. The framework re-exports `z`; import error factories from `@cyanheads/mcp-ts-core/errors` and utilities from `@cyanheads/mcp-ts-core/utils`. Service consumers import from `src/services/epss/index.ts`.

Exports and files carry concise JSDoc `@fileoverview` / `@module` documentation. Descriptions are single strings or template literals. Every public schema field has `.describe()` and is JSON-Schema-serializable.

## Skills

Run `bun run list-skills` for the current registry. Canonical development skills live in `framework-skills/`; agent copies live in `.claude/skills/` and `.agents/skills/`. They are contributor instructions, not installed plugin skills. After framework updates, follow `framework-skills/maintenance/SKILL.md` to sync them. Root `skills/` is the separate, author-managed tree the server publishes to the agents that install it (`add-skill`); no sync creates or modifies it.

Read the matching skill before adding tools/services/tests, field-testing, reviewing definition language, simplifying code, auditing security, polishing metadata, or releasing. A scoped sub-agent follows its assigned phase; it does not start an orchestration workflow.

## Commands

Use `bun run <script>`. Tests use Vitest: `bun run test`, never bare `bun test`.

| Command | Purpose |
|:---|:---|
| `build` / `rebuild` / `clean` | Compile; clean and compile; remove build artifacts |
| `devcheck` | Raw lint, format, typecheck, packaging, security, and sync gates |
| `test` / `test:coverage` | Vitest suite; Istanbul coverage |
| `lint:mcp` / `lint:packaging` | Definition contracts; metadata and launch checks |
| `format` / `format:unsafe` | Biome safe fixes; unsafe fixes requiring diff review |
| `tree` / `list-skills` | Generate `docs/tree.md`; print skill registry |
| `start` / `start:stdio` / `start:http` | Built Node entrypoint; explicit transport variants |
| `changelog:build` / `changelog:check` | Generate/check changelog rollup |
| `bundle` | Build, pack, clean `dist/first-epss-mcp-server.mcpb` |
| `release:github` / `publish-mcp` | Release workflow helpers |
| `audit:fix` | Resolve vulnerable dependencies within current ranges |
| `audit:refresh` | Full lockfile re-resolution; not a routine audit remedy |

Do not change framework adoption, lower the release-age guard, add dependency overrides, or refresh the lockfile without the task's authorization.

## Testing and verification

Automated tests make no live upstream requests. Install strict global fetch fakes below the real native API exchange and framework metadata fetch helper; do not mock `EpssService` public methods. Exercise handlers with `createMockContext()` and check structured/text parity, sparse payloads, missing/deferred CVEs, calendar gaps, candidate continuation, cancellation, retries, and model attribution. API error bodies are inspected privately and never logged; preserve one attempt deadline across headers and body reads.

Run raw `bun run devcheck`, `bun run rebuild`, and `bun run test` before handback. Read warnings as well as exit codes. Verification runs locally. `.github/workflows/codeql.yml` is the only GitHub Actions workflow; do not add duplicate local-gate workflows.

## Bundling and metadata

`manifest.json` defines the Node stdio MCPB launch. `.mcpbignore` excludes source, tests, scripts, docs, coverage, plugin manifests, agent docs, and private material with root-anchored lines only (`/docs/`, never `docs/`); root `skills/` ships. `scripts/clean-mcpb.ts` prunes dev dependencies, package-root agent docs, native bindings, node-gyp output, and build-only framework files after packing; nested runtime `skills/` modules (the MCP SDK's `dist/ext/skills/`) stay, pinned by `tests/scripts/agent-doc-entry.test.ts`.

Keep package, registry, MCPB, Claude/Codex plugins, the Agent Plugins root pair (`plugin.json` + `mcp.json`), Docker labels, and README consistent. A new user-supplied env variable must be wired through `server.json`, MCPB `user_config` / `mcp_config.env`, Claude `userConfig`, and Codex `env_vars`. An empty runtime env value replaces the user's value; it is not an optional-config hint.

## Changelog

Per-release sources live at `changelog/<major.minor>.x/<version>.md`, with concrete version/date and `summary` frontmatter. `changelog/template.md` stays pristine. `CHANGELOG.md` is generated by `bun run changelog:build`; never hand-edit it. Dependency entries name the package and old → new range.

## Publishing

**Every release goes through a straight-through release PR** — `git-wrapup`'s "Release PR mode", mode `straight-through`. Run `git-wrapup` then `release-and-publish` on `release/<version>`. Fast-forward `main` locally with `git merge --ff-only`; never merge through the GitHub UI or `gh pr merge`. Publish to npm, MCP Registry, GHCR, and a GitHub Release with the `first-epss-mcp-server.mcpb` asset.

## Checklist

- [ ] Domain changes preserve bounded requests, explicit unknowns, and FIRST/Empirical Security attribution.
- [ ] Schema fields are described and JSON-Schema-serializable.
- [ ] Inline error contracts and success notices give actionable next steps.
- [ ] Text output preserves every semantic structured-output field.
- [ ] Fetch-boundary integration tests cover sparse data and operational failures.
- [ ] Metadata/install identities and user-config wiring agree across manifests.
- [ ] README capabilities/configuration and `docs/design.md` match source.
- [ ] Raw devcheck, rebuild, and the full test script pass.
