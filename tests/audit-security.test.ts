import { describe, expect, it } from 'vitest';
import { verifyAuditChain } from '../packages/core/src/audit-anchor.js';
import { AuditLogger, hashesEqual } from '../packages/core/src/audit-logger.js';

function makeLogger(count = 2): AuditLogger {
  const logger = new AuditLogger();
  for (let i = 0; i < count; i += 1) {
    logger.append({
      sessionId: 'audit-security-test',
      tool: 'read_file',
      decision: 'ALLOWED',
      sanitizedInputs: { i },
      executionTimeMs: 1,
    });
  }
  return logger;
}

describe('audit hash verification', () => {
  it('compares hashes safely and rejects malformed values', () => {
    expect(hashesEqual('a'.repeat(64), 'a'.repeat(64))).toBe(true);
    expect(hashesEqual('a'.repeat(64), 'b'.repeat(64))).toBe(false);
    expect(hashesEqual('a'.repeat(64), 'short')).toBe(false);
    expect(hashesEqual('a'.repeat(64), null)).toBe(false);
  });

  it('verifies intact chains and rejects tampered or malformed records', () => {
    const logger = makeLogger();
    expect(logger.verify()).toMatchObject({ ok: true, checked: 2 });
    expect(verifyAuditChain(logger.trail())).toMatchObject({ ok: true, checked: 2 });

    const tampered = logger.trail();
    tampered[1] = { ...tampered[1]!, reason: 'changed after writing' };
    expect(verifyAuditChain(tampered)).toMatchObject({ ok: false, brokenAt: 2 });

    const malformed = logger.trail();
    malformed[0] = { ...malformed[0]!, hash: 'not-a-hash' };
    expect(() => verifyAuditChain(malformed)).not.toThrow();
    expect(verifyAuditChain(malformed).ok).toBe(false);
  });
});
