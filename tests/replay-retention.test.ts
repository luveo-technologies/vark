import { describe, expect, it } from 'vitest';
import { ReplayEngine } from '../packages/core/src/security/replay/replay-engine.js';

function context(sessionId: string, tool: string) {
  return {
    sessionId,
    tool,
    args: {},
    result: null,
    executionTimeMs: 1,
    timestamp: 1_000,
    envSnapshot: {},
    mockCalls: [],
  };
}

describe('ReplayEngine bounded retention', () => {
  it('evicts the oldest record from the global and session indexes', () => {
    const engine = new ReplayEngine({ maxReplays: 2 });
    const first = engine.record(context('session-a', 'a1'));
    const second = engine.record(context('session-b', 'b1'));
    const third = engine.record(context('session-a', 'a2'));

    expect(engine.replayCount).toBe(2);
    expect(engine.getReplay(first.replayId)).toBeUndefined();
    expect(engine.getSessionReplays('session-a').map((replay) => replay.replayId)).toEqual([
      third.replayId,
    ]);
    expect(engine.getSessionReplays('session-b').map((replay) => replay.replayId)).toEqual([
      second.replayId,
    ]);
    expect(engine.sessionCount).toBe(2);
  });

  it('removes a session index when its last replay is evicted', () => {
    const engine = new ReplayEngine({ maxReplays: 1 });
    const first = engine.record(context('session-a', 'a1'));
    engine.record(context('session-b', 'b1'));

    expect(engine.getReplay(first.replayId)).toBeUndefined();
    expect(engine.getSessionReplays('session-a')).toEqual([]);
    expect(engine.sessionCount).toBe(1);

    engine.clearSession('session-b');
    expect(engine.sessionCount).toBe(0);
  });

  it('honors zero retention without leaving stale session state', () => {
    const engine = new ReplayEngine({ maxReplays: 0 });
    const replay = engine.record(context('session-a', 'a1'));

    expect(engine.replayCount).toBe(0);
    expect(engine.getReplay(replay.replayId)).toBeUndefined();
    expect(engine.getSessionReplays('session-a')).toEqual([]);
    expect(engine.sessionCount).toBe(0);
  });
});
