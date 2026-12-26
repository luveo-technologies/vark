import { describe, expect, it } from 'vitest';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { verifyAuditChain } from '../packages/core/src/audit-anchor.js';
import { AuditLogger, hashesEqual } from '../packages/core/src/audit-logger.js';
import { runAuditVerify } from '../packages/core/src/cli/commands/audit.js';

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

  it('rejects reordered log records instead of sorting them into validity', async () => {
    const directory = await mkdtemp(join(tmpdir(), 'vark-audit-security-'));
    try {
      const logger = makeLogger();
      const path = join(directory, 'audit.jsonl');
      const lines = logger.toJSONL().trim().split('\n');
      await writeFile(path, lines.join('\n'), 'utf8');
      expect((await runAuditVerify(path)).valid).toBe(true);

      await writeFile(path, lines.reverse().join('\n'), 'utf8');
      expect((await runAuditVerify(path)).valid).toBe(false);
    } finally {
      await rm(directory, { recursive: true, force: true });
    }
  });
});
