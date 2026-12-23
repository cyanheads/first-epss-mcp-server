/**
 * @fileoverview Date and pasted-CVE input compatibility and bounded parsing.
 * @module tests/services/epss/input-contracts.test
 */
import { z } from '@cyanheads/mcp-ts-core';
import { describe, expect, it } from 'vitest';
import { epssQueryThreshold } from '@/mcp-server/tools/definitions/epss-query-threshold.tool.js';
import { cvesSchema, dateSchema } from '@/mcp-server/tools/schemas.js';
import { isCve, normalizeCve, splitCveInput } from '@/services/epss/normalization.js';

describe('threshold limit input contract', () => {
  it.each([1, 100, 10000, 10001, Number.MAX_SAFE_INTEGER])(
    'accepts positive safe integer %s',
    (limit) => {
      expect(epssQueryThreshold.input.parse({ minEpss: 0, limit }).limit).toBe(limit);
    },
  );
  it.each([0, -1, 1.5, Infinity, -Infinity, NaN, Number.MAX_SAFE_INTEGER + 1])(
    'rejects invalid limit %s',
    (limit) => {
      expect(epssQueryThreshold.input.safeParse({ minEpss: 0, limit }).success).toBe(false);
    },
  );
  it('preserves the omitted default', () => {
    expect(epssQueryThreshold.input.parse({ minEpss: 0 }).limit).toBe(100);
  });
});

describe('date input compatibility', () => {
  it('advertises the linear blank-or-date pattern', () => {
    expect(z.toJSONSchema(dateSchema).pattern).toBe('^\\s*(?:\\d{4}-\\d{2}-\\d{2}\\s*)?$');
  });
  it.each(['', ' ', '\t\n', '\u2003', '\u00a0', '2024-02-29', '\u2003 2024-02-29\n'])(
    'preserves accepted date %j',
    (value) => {
      expect(dateSchema.parse(value)).toBe(value);
    },
  );
  it.each(['2024-02-30', '2021-04-13', 'bad'])('rejects invalid date %j', (value) => {
    expect(dateSchema.safeParse(value).success).toBe(false);
  });
});

describe('pasted CVE compatibility', () => {
  const legacyNormalizeCve = (value: string) =>
    value
      .trim()
      .toUpperCase()
      .replace(/[\u2010-\u2015\u2212\uFE63\uFF0D]/g, '-');
  const legacySplitCves = (value: string) =>
    value
      .split(/[\s,;]+/)
      .map((part) => part.trim())
      .filter(Boolean);

  it.each([
    '\u2010',
    '\u2011',
    '\u2012',
    '\u2013',
    '\u2014',
    '\u2015',
    '\u2212',
    '\uFE63',
    '\uFF0D',
  ])('canonicalizes dash %s', (dash) => {
    expect(normalizeCve(` cve${dash}2026${dash}1000 `)).toBe('CVE-2026-1000');
  });
  it.each([' ', '\t', '\n', '\r\n', ',', ';', '\u2003'])('splits delimiter %j', (separator) => {
    expect(cvesSchema.parse(`CVE-2026-1000${separator}CVE-2026-1001`)).toEqual([
      'CVE-2026-1000',
      'CVE-2026-1001',
    ]);
  });

  it('replays every 0.3.0 working input transformation identically', () => {
    const workingArrayInputs = [
      'CVE-2023-4966',
      '  cve-2023-4966  ',
      '\tCVE\u20132023\u20144966\n',
      'CVE-2026-12345678',
      'CVE\u22122021\uFF0D44228',
    ];
    for (const input of workingArrayInputs) {
      expect(normalizeCve(input)).toBe(legacyNormalizeCve(input));
      expect(isCve(normalizeCve(input))).toBe(true);
    }
    const workingStringInputs = [
      'CVE-2023-4966, CVE-2021-44228',
      'CVE-2023-4966;CVE-2021-44228\nCVE-2024-0001\tCVE-2025-99999',
      '  cve-2023-4966 ,  cve\u20132021\u201344228  ',
    ];
    for (const input of workingStringInputs) {
      expect(cvesSchema.parse(input).map(normalizeCve)).toEqual(
        legacySplitCves(input).map(legacyNormalizeCve),
      );
    }
  });

  it.each([
    'CVE 2023 4966',
    'cve 2023 4966',
    'cve_2023_4966',
    'CVE-2023 4966',
    'CVE 2023-4966',
    'CVE-2023_4966',
    'CVE_2023-4966',
    'CVE_2023 4966',
    'CVE 2023_4966',
    'CVE\t2023\t4966',
    'CVE\u00a02023\u20034966',
    'CVE\u20132023 4966',
    'CVE 2023\u20144966',
    'CVE - 2023 - 4966',
    '  CVE   2023   4966  ',
  ])('normalizes horizontal spaced/underscored/mixed form %j as array and string', (raw) => {
    expect(normalizeCve(raw)).toBe('CVE-2023-4966');
    expect(cvesSchema.parse(raw).map(normalizeCve)).toEqual(['CVE-2023-4966']);
  });

  it.each([
    ['CVE 2023 4966, CVE-2024-0001', ['CVE-2023-4966', 'CVE-2024-0001']],
    ['CVE 2023 4966 CVE 2024 0001', ['CVE-2023-4966', 'CVE-2024-0001']],
    [
      'cve_2023_4966;CVE-2023 4966\nCVE 2024-0001',
      ['CVE-2023-4966', 'CVE-2023-4966', 'CVE-2024-0001'],
    ],
    ['CVE\u20132023 4966\r\nCVE 2024\u20140001', ['CVE-2023-4966', 'CVE-2024-0001']],
  ])('splits combined string list %j into expected CVEs', (raw, expected) => {
    expect(cvesSchema.parse(raw).map(normalizeCve)).toEqual(expected);
  });

  it.each([
    'CVE',
    'CVE 2023',
    'CVE-2023',
    'CVE 2023 496',
    'CVE\n2023\n4966',
    'CVE 2023\n4966',
    'CVE\v2023\v4966',
    'CVE\f2023\f4966',
    'CVE\u20282023\u20284966',
    'CVE\u20292023\u20294966',
    'CVE--2023--4966',
    'CVE__2023__4966',
    'CVE-_2023-4966',
    'CVE20234966',
    'MYCVE 2023 4966',
    'CVE 2023 4966foo',
    '(CVE 2023 4966)',
    'CVE 2023 4966.',
  ])('keeps malformed or cross-line input %j invalid without fabricating a CVE', (raw) => {
    expect(isCve(normalizeCve(raw))).toBe(false);
    const pieces = cvesSchema.parse(raw).map(normalizeCve);
    expect(pieces.every((piece) => !isCve(piece))).toBe(true);
  });
});

describe('linear caller-text parsing', () => {
  it.each([' ', '\n', ' \n', '[', '[[', 'CVE−', 'CVE-CVE-', 'CVE ', 'CVE_', 'CVE 2023 ', 'CVE - '])(
    'bounds CPU over repeated prefix %j',
    (prefix) => {
      const pattern = new RegExp(z.toJSONSchema(dateSchema).pattern!);
      const samples: number[] = [];
      for (const size of [5000, 20000, 80000, 320000]) {
        const value = `${prefix.repeat(Math.ceil(size / prefix.length)).slice(0, size)}\n!`;
        const start = process.threadCpuUsage();
        for (let i = 0; i < 50; i++) {
          expect(pattern.test(value)).toBe(false);
          expect(normalizeCve(value)).toContain('!');
          expect(splitCveInput(value).at(-1)).toBe('!');
        }
        const cpu = process.threadCpuUsage(start);
        const micros = cpu.user + cpu.system;
        expect(micros).toBeLessThan(2_000_000);
        samples.push(micros);
      }
      expect(samples[3]! / Math.max(samples[0]!, 1000)).toBeLessThan(256);
    },
    15000,
  );
});
