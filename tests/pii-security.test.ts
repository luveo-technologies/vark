import { describe, expect, it } from 'vitest';
import { PiiAnonymizer } from '../packages/core/src/security/pii/pii-anonymizer.js';

describe('PII anonymizer overlap handling', () => {
  it('replaces overlapping matches once and restores the original text', () => {
    const original = 'secret_value';
    const anonymizer = new PiiAnonymizer({
      salt: 'test-salt',
      customPatterns: [
        { type: 'email', pattern: /secret/g },
        { type: 'api_key', pattern: /secret_value/g },
      ],
    });

    const result = anonymizer.anonymize(original);

    expect(result.matches).toHaveLength(1);
    expect(result.matches[0]).toMatchObject({ type: 'api_key', value: original });
    expect(result.anonymized).toBe(result.matches[0]!.token);
    expect(anonymizer.denormalize(result.anonymized)).toBe(original);
  });
});
