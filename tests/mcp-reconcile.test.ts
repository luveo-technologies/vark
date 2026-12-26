import { describe, expect, it } from 'vitest';
import { VarkMCPAdapter } from '../packages/mcp/src/bridge.js';

function descriptor(name = 'fetch_page') {
  return {
    name,
    description: `Description for ${name}.`,
    inputSchema: { type: 'object', properties: {} },
  };
}

function makeAdapter(): VarkMCPAdapter {
  return new VarkMCPAdapter({
    executor: async (tool, args) => ({ ok: true, tool: tool.name, args }),
  });
}

describe('MCP complete-list reconciliation', () => {
  it('accepts an unchanged complete listing', () => {
    const adapter = makeAdapter();
    adapter.wrapTools([descriptor()]);

    expect(adapter.reconcile([descriptor()], { requireAll: true })).toEqual([]);
  });

  it('keeps partial listings compatible by default', async () => {
    const adapter = makeAdapter();
    const [wrapped] = adapter.wrapTools([descriptor()]);

    expect(adapter.reconcile([])).toEqual([]);
    expect((await wrapped!.execute({})).success).toBe(true);
  });

  it('refuses a wrapped tool missing from a complete listing', async () => {
    const adapter = makeAdapter();
    const [, removed] = adapter.wrapTools([descriptor(), descriptor('delete_file')]);

    const failures = adapter.reconcile([descriptor()], { requireAll: true });

    expect(failures).toHaveLength(1);
    expect(failures[0]!.name).toBe('delete_file');
    expect(failures[0]!.reason).toContain('disappeared');
    expect(failures[0]!.reason).toContain('rug pull');
    expect(
      adapter.runtime.audit.trail().filter((entry) => entry.blockedBy === 'DESCRIPTOR_PIN_VIOLATION'),
    ).toHaveLength(1);
    expect(adapter.reconcile([descriptor()], { requireAll: true })).toEqual([]);

    const result = await removed!.execute({});
    expect(result.success).toBe(false);
    expect(result.blockedBy).toBe('DESCRIPTOR_PIN_VIOLATION');
  });

  it('fails closed when a required complete listing is not an array', async () => {
    const adapter = makeAdapter();
    const [wrapped] = adapter.wrapTools([descriptor()]);

    const failures = adapter.reconcile(null, { requireAll: true });

    expect(failures).toHaveLength(1);
    expect(failures[0]!.reason).toContain('not an array');
    expect((await wrapped!.execute({})).success).toBe(false);
  });
});
