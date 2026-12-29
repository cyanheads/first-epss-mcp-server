/**
 * @fileoverview One deadline across FIRST requests, retries, parsing and aggregation.
 * @module services/epss/call-deadline
 */
import type { Context } from '@cyanheads/mcp-ts-core';
import { checkSignal, safeError } from './errors.js';

/** Preserve caller cancellation and only expose the endpoint's safe error fields. */
export async function withCallDeadline<T>(
  ctx: Context,
  endpoint: 'scores' | 'snapshot',
  run: (signal: AbortSignal) => Promise<T>,
): Promise<T> {
  const controller = new AbortController();
  const timer = setTimeout(
    () => controller.abort(new DOMException('Whole-call deadline.', 'TimeoutError')),
    45_000,
  );
  const signal = ctx.signal ? AbortSignal.any([controller.signal, ctx.signal]) : controller.signal;
  try {
    checkSignal(signal, endpoint);
    const result = await run(signal);
    checkSignal(signal, endpoint);
    return result;
  } catch (error) {
    checkSignal(signal, endpoint);
    throw safeError(error, endpoint);
  } finally {
    clearTimeout(timer);
  }
}
