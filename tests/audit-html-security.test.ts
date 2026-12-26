import { describe, expect, it } from 'vitest';
import { exportAudit } from '../packages/core/src/cli/commands/audit.js';
import type { AuditEntry } from '../packages/core/src/types.js';

const baseEntry: AuditEntry = {
  seq: 1,
  timestamp: '2026-01-01T00:00:00.000Z',
  sessionId: 'session-a',
  tool: 'echo',
  decision: 'ALLOWED',
  sanitizedInputs: {},
  inputRedactions: 0,
  outputRedactions: 0,
  injectionSanitized: 0,
  executionTimeMs: 1,
  inspectionMs: 0,
  tokensSaved: 0,
  findings: [],
  prevHash: '0'.repeat(64),
  hash: '1'.repeat(64),
};

describe('audit HTML export', () => {
  it('escapes untrusted fields instead of emitting active markup', () => {
    const entry: AuditEntry = {
      ...baseEntry,
      timestamp: '<script>alert("time")</script>',
      sessionId: '"><script>alert("session")</script>',
      tool: '<img src=x onerror="alert(1)">',
      reason: '<svg onload=alert(1)> & details',
    };

    const html = exportAudit([entry], 'html');

    expect(html).not.toContain('<script>');
    expect(html).not.toContain('<img');
    expect(html).not.toContain('<svg');
    expect(html).toContain('&lt;script&gt;');
    expect(html).toContain('&lt;img src=x onerror=&quot;alert(1)&quot;&gt;');
    expect(html).toContain('&lt;svg onload=alert(1)&gt; &amp; details');
  });

  it('continues to render ordinary audit rows', () => {
    const html = exportAudit([baseEntry], 'html');

    expect(html).toContain('<tr class="ok">');
    expect(html).toContain('<td>echo</td>');
    expect(html).toContain('<td>ALLOWED</td>');
  });
});
