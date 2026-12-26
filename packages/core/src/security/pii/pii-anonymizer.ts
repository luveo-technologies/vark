/**
 * Reversible PII Anonymization
 *
 * Masks sensitive PII (emails, SSNs, credit cards, phone numbers) with
 * session-scoped deterministic tokens (`[USER_REF_1]`) and securely reverses
 * them only at authorized boundary egress.
 *
 * The anonymization is deterministic within a session: the same PII value
 * always maps to the same token, so tool logic that depends on consistency
 * continues to work.
 */

import { createHash, randomBytes } from 'node:crypto';

export type PiiType = 'email' | 'ssn' | 'credit_card' | 'phone' | 'ip_address' | 'api_key';

export interface PiiMatch {
  type: PiiType;
  start: number;
  end: number;
  value: string;
  token: string;
}

export interface PiiScanResult {
  /** Text with PII replaced by tokens. */
  anonymized: string;
  /** All PII matches found. */
  matches: PiiMatch[];
  /** Mapping from token to original value (for reversal). */
  tokenMap: Map<string, string>;
}

export interface PiiConfig {
  /** Salt for deterministic token generation. @default random per session */
  salt?: string;
  /**
   * Custom PII patterns. Patterns are scanned globally whether or not they
   * have the `g` flag, and their caller-owned `lastIndex` is left unchanged.
   */
  customPatterns?: Array<{ type: PiiType; pattern: RegExp }>;
}

type PiiCandidate = Omit<PiiMatch, 'token'> & { order: number };

const PII_PATTERNS: Array<{ type: PiiType; pattern: RegExp }> = [
  { type: 'email', pattern: /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g },
  { type: 'ssn', pattern: /\b\d{3}-\d{2}-\d{4}\b/g },
  { type: 'credit_card', pattern: /\b(?:\d{4}[-\s]?){3}\d{4}\b/g },
  { type: 'phone', pattern: /\b(?:\+?1[-.\s]?)?\(?\d{3}\)?[-.\s]?\d{3}[-.\s]?\d{4}\b/g },
  { type: 'ip_address', pattern: /\b(?:\d{1,3}\.){3}\d{1,3}\b/g },
  { type: 'api_key', pattern: /\b(?:sk|pk|ak|key|token|secret)_[A-Za-z0-9_-]{16,}\b/gi },
];

/**
 * Session-scoped PII anonymizer. Deterministic within a session.
 */
export class PiiAnonymizer {
  readonly #salt: string;
  readonly #customPatterns: Array<{ type: PiiType; pattern: RegExp }>;
  readonly #tokenMap = new Map<string, string>();
  readonly #valueToToken = new Map<string, string>();
  #counter = 0;

  constructor(config: PiiConfig = {}) {
    this.#salt = config.salt ?? randomBytes(16).toString('hex');
    this.#customPatterns = config.customPatterns ?? [];
  }

  /** Anonymize PII in text, replacing with deterministic session tokens. */
  anonymize(text: string): PiiScanResult {
    const allPatterns = [...PII_PATTERNS, ...this.#customPatterns];
    const candidates: PiiCandidate[] = [];

    // Collect matches without creating tokens yet. Overlapping matches are
    // resolved below so replacements never use stale offsets.
    for (const { type, pattern } of allPatterns) {
      // matchAll requires a global regex. Clone instead of changing the
      // caller's regex so custom patterns work with either flag set and
      // repeated scans start from the same position.
      const flags = pattern.global ? pattern.flags : `${pattern.flags}g`;
      // The pattern is intentionally caller-supplied; cloning is required to
      // add global scanning without changing the caller's regex state.
      // eslint-disable-next-line security/detect-non-literal-regexp
      const scanningPattern = new RegExp(pattern.source, flags);
      for (const match of text.matchAll(scanningPattern)) {
        const value = match[0];
        if (value.length === 0) continue;
        const start = match.index ?? 0;
        candidates.push({ type, start, end: start + value.length, value, order: candidates.length });
      }
    }

    // Prefer the longest match when patterns overlap. Pattern order breaks
    // ties, keeping behavior deterministic for custom scanners.
    const byPriority = [...candidates].sort(
      (a, b) =>
        b.end - b.start - (a.end - a.start) || a.start - b.start || a.order - b.order,
    );
    const occupied: Array<[number, number]> = [];
    const selected: PiiCandidate[] = [];
    for (const candidate of byPriority) {
      const overlaps = occupied.some(
        ([from, to]) => candidate.start < to && candidate.end > from,
      );
      if (overlaps) continue;
      occupied.push([candidate.start, candidate.end]);
      selected.push(candidate);
    }

    // Preserve pattern order for token assignment, then replace from the end
    // so each replacement uses offsets from the original input.
    selected.sort((a, b) => a.order - b.order);
    const matches: PiiMatch[] = [];
    const tokenMap = new Map<string, string>();
    for (const candidate of selected) {
      const token = this.#getOrCreateToken(candidate.value);
      matches.push({
        type: candidate.type,
        start: candidate.start,
        end: candidate.end,
        value: candidate.value,
        token,
      });
      tokenMap.set(token, candidate.value);
    }
    matches.sort((a, b) => b.start - a.start || b.end - a.end);

    let anonymized = text;
    for (const match of matches) {
      anonymized = anonymized.slice(0, match.start) + match.token + anonymized.slice(match.end);
    }

    return { anonymized, matches, tokenMap };
  }

  /** Reverse anonymization, restoring original PII values. */
  denormalize(text: string): string {
    let result = text;
    for (const [token, value] of this.#tokenMap) {
      result = result.split(token).join(value);
    }
    return result;
  }

  /** Check if a token is a valid anonymization token. */
  isToken(token: string): boolean {
    return this.#tokenMap.has(token);
  }

  /** Get the original value for a token. */
  getTokenValue(token: string): string | undefined {
    return this.#tokenMap.get(token);
  }

  /** Get all token mappings. */
  getAllTokens(): ReadonlyMap<string, string> {
    return new Map(this.#tokenMap);
  }

  /** Clear all token mappings. */
  clear(): void {
    this.#tokenMap.clear();
    this.#valueToToken.clear();
    this.#counter = 0;
  }

  get tokenCount(): number {
    return this.#tokenMap.size;
  }

  #getOrCreateToken(value: string): string {
    const existing = this.#valueToToken.get(value);
    if (existing) return existing;

    this.#counter += 1;
    const hash = createHash('sha256').update(this.#salt + value).digest('hex').slice(0, 8);
    const token = `[USER_REF_${this.#counter}_${hash}]`;
    this.#tokenMap.set(token, value);
    this.#valueToToken.set(value, token);
    return token;
  }
}

/**
 * Create a session-scoped anonymizer with a fixed salt.
 */
export function createPiiAnonymizer(sessionId: string, config?: Omit<PiiConfig, 'salt'>): PiiAnonymizer {
  const salt = createHash('sha256').update(`vark-pii-${sessionId}`).digest('hex');
  return new PiiAnonymizer({ ...config, salt });
}
