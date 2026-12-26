import { describe, expect, it } from 'vitest';
import { filterAuditEntries } from '../packages/core/src/cli/commands/audit.js';
import type { AuditEntry } from '../packages/core/src/types.js';

function entry(seq: number, sessionId: string, decision: AuditEntry['decision']): AuditEntry {
  return {
    seq,
    timestamp: `2026-01-01T00:00:0${seq}.000Z`,
    sessionId,
    tool: 'echo',
    decision,
    sanitizedInputs: {},
    inputRedactions: 0,
    outputRedactions: 0,
    injectionSanitized: 0,
    executionTimeMs: 1,
    inspectionMs: 0,
    tokensSaved: 0,
    findings: [],
    prevHash: '0'.repeat(64),
    hash: String(seq).padStart(64, '0'),
  };
}

const entries = [
  entry(1, 'session-a', 'ALLOWED'),
  entry(2, 'session-b', 'CIRCUIT_BREAKER'),
  entry(3, 'session-a', 'CIRCUIT_BREAKER'),
  entry(4, 'session-a', 'ALLOWED'),
];

describe('audit export filters', () => {
  it('filters by session and inclusive sequence range', () => {
    expect(filterAuditEntries(entries, { session: 'session-a', from: 2, to: 4 }).map((e) => e.seq)).toEqual([
      3, 4,
    ]);
  });

  it('combines filters and accepts case-insensitive decisions', () => {
    const selected = filterAuditEntries(entries, {
      session: 'session-a',
      decision: 'circuit_breaker',
      from: 1,
      to: 3,
    });

    expect(selected.map((e) => e.seq)).toEqual([3]);
  });

  it('returns an empty selection without mutating the source', () => {
    const selected = filterAuditEntries(entries, { session: 'missing' });

    expect(selected).toEqual([]);
    expect(entries).toHaveLength(4);
  });
});
