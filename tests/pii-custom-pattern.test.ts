import { describe, expect, it } from 'vitest';
import { PiiAnonymizer } from '../packages/core/src/security/pii/pii-anonymizer.js';

describe('PII custom pattern scanning', () => {
  it('scans non-global custom regexes and restores the original text', () => {
    const pattern = /INTERNAL-\d+/;
    pattern.lastIndex = 3;
    const anonymizer = new PiiAnonymizer({
      salt: 'custom-pattern-test',
      customPatterns: [{ type: 'api_key', pattern }],
    });
    const input = 'INTERNAL-123 and INTERNAL-456';

    const result = anonymizer.anonymize(input);

    expect(result.matches).toHaveLength(2);
    expect(result.anonymized).not.toContain('INTERNAL-');
    expect(anonymizer.denormalize(result.anonymized)).toBe(input);
    expect(pattern.lastIndex).toBe(3);
  });

  it('does not consume a global custom regex lastIndex', () => {
    const pattern = /INTERNAL-\d+/g;
    pattern.lastIndex = 4;
    const anonymizer = new PiiAnonymizer({
      salt: 'custom-pattern-test',
      customPatterns: [{ type: 'api_key', pattern }],
    });

    const result = anonymizer.anonymize('INTERNAL-123 INTERNAL-456');

    expect(result.matches).toHaveLength(2);
    expect(pattern.lastIndex).toBe(4);
  });
});
