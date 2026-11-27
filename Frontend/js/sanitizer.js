/**
 * Client-Side PII Detection, Validation, and Redaction Engine
 * Zero external dependencies. Runs 100% locally in browser or Node.js.
 */
(function (root, factory) {
  if (typeof module === 'object' && module.exports) {
    module.exports = factory();
  } else {
    root.PiiSanitizer = factory();
  }
})(typeof self !== 'undefined' ? self : this, function () {
  'use strict';

  const ENTITY_TYPES = {
    EMAIL: 'EMAIL',
    CREDIT_CARD: 'CREDIT_CARD',
    AADHAAR: 'AADHAAR',
    PAN: 'PAN',
    IP_ADDRESS: 'IP_ADDRESS',
    PHONE: 'PHONE',
  };

  const ENTITY_META = {
    EMAIL: {
      label: 'Email Address',
      shortLabel: 'EMAIL',
      pseudoPrefix: 'USER',
      priority: 100,
    },
    CREDIT_CARD: {
      label: 'Credit Card',
      shortLabel: 'CARD',
      pseudoPrefix: 'CARD',
      priority: 95,
    },
    AADHAAR: {
      label: 'Indian Aadhaar',
      shortLabel: 'AADHAAR',
      pseudoPrefix: 'AADHAAR',
      priority: 85,
    },
    PAN: {
      label: 'Indian PAN',
      shortLabel: 'PAN',
      pseudoPrefix: 'PAN',
      priority: 80,
    },
    IP_ADDRESS: {
      label: 'IP Address',
      shortLabel: 'IP',
      pseudoPrefix: 'IP',
      priority: 75,
    },
    PHONE: {
      label: 'Phone Number',
      shortLabel: 'PHONE',
      pseudoPrefix: 'PHONE',
      priority: 70,
    },
  };

  const REDACTION_MODES = {
    FULL: 'full',
    PARTIAL: 'partial',
    PSEUDONYM: 'pseudonym',
  };

  /**
   * Luhn algorithm validation for payment card numbers.
   * Accepts a digit string (or formatted string, stripping spaces/hyphens).
   * Rejects strings outside 13-19 digits or composed of a single repeated digit.
   */
  function isValidLuhn(rawValue) {
    const digits = String(rawValue).replace(/[\s-]/g, '');
    if (!/^\d{13,19}$/.test(digits)) {
      return false;
    }
    // Reject trivial repeated-digit strings like 0000000000000000
    if (/^(\d)\1+$/.test(digits)) {
      return false;
    }

    let sum = 0;
    let shouldDouble = false;
    for (let i = digits.length - 1; i >= 0; i--) {
      let digit = digits.charCodeAt(i) - 48;
      if (shouldDouble) {
        digit *= 2;
        if (digit > 9) {
          digit -= 9;
        }
      }
      sum += digit;
      shouldDouble = !shouldDouble;
    }
    return sum % 10 === 0;
  }

  /**
   * Check whether a span in `text` is cleanly bounded from adjacent digits or hyphens.
   * Prevents slicing a 10-digit phone or 12-digit Aadhaar out of a 16-digit non-Luhn number.
   */
  function hasCleanNumericBoundary(text, start, end) {
    const prev = start > 0 ? text[start - 1] : '';
    const next = end < text.length ? text[end] : '';
    if (/\d/.test(prev) || /\d/.test(next)) {
      return false;
    }
    if (prev === '-' && start >= 2 && /\d/.test(text[start - 2])) {
      return false;
    }
    if (next === '-' && end + 1 < text.length && /\d/.test(text[end + 1])) {
      return false;
    }
    return true;
  }

  function isWordOrBoundaryChar(ch) {
    return !ch || !/[A-Za-z0-9_]/.test(ch);
  }

  /**
   * Collect candidate detections for all enabled entity types, plus Luhn rejection diagnostics.
   */
  function detectEntities(text, options = {}) {
    if (!text) {
      return {
        entities: [],
        counts: createEmptyCounts(),
        luhnRejected: [],
      };
    }

    const enabledTypes = options.enabledTypes || {
      EMAIL: true,
      CREDIT_CARD: true,
      AADHAAR: true,
      PAN: true,
      IP_ADDRESS: true,
      PHONE: true,
    };

    const candidates = [];
    const luhnRejected = [];

    // 1. Emails
    if (enabledTypes.EMAIL) {
      const emailRegex = /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g;
      let m;
      while ((m = emailRegex.exec(text)) !== null) {
        candidates.push({
          type: ENTITY_TYPES.EMAIL,
          start: m.index,
          end: m.index + m[0].length,
          value: m[0],
          normalized: m[0].toLowerCase(),
          validation: 'RFC-like Email',
        });
      }
    }

    // 2. Credit Cards (13-19 digits, optionally grouped by single space or hyphen) + Luhn check
    if (enabledTypes.CREDIT_CARD) {
      const cardCandidateRegex = /(?<![A-Za-z0-9.-])(?:\d{4}(?:[ -]\d{4}){2,3}(?:[ -]\d{1,3})?|\d{4}[ -]\d{6}[ -]\d{5}|\d{13,19})(?![A-Za-z0-9.-])/g;
      let m;
      while ((m = cardCandidateRegex.exec(text)) !== null) {
        const raw = m[0];
        const digits = raw.replace(/[\s-]/g, '');
        if (digits.length < 13 || digits.length > 19) continue;
        if (!hasCleanNumericBoundary(text, m.index, m.index + raw.length)) continue;

        if (isValidLuhn(digits)) {
          candidates.push({
            type: ENTITY_TYPES.CREDIT_CARD,
            start: m.index,
            end: m.index + raw.length,
            value: raw,
            normalized: digits,
            validation: 'Luhn Valid',
          });
        } else {
          luhnRejected.push({
            start: m.index,
            end: m.index + raw.length,
            value: raw,
            reason: 'Failed Luhn checksum',
          });
        }
      }
    }

    // 3. Indian Aadhaar (12 digits: XXXX XXXX XXXX, XXXX-XXXX-XXXX, or 12 continuous digits starting with 2-9)
    if (enabledTypes.AADHAAR) {
      const aadhaarRegex = /(?:\d{4}[ -]\d{4}[ -]\d{4}|[2-9]\d{11})/g;
      let m;
      while ((m = aadhaarRegex.exec(text)) !== null) {
        const start = m.index;
        const end = start + m[0].length;
        if (!hasCleanNumericBoundary(text, start, end)) continue;
        // Avoid matching inside strings like 1234-5678-9012-3456 or letter-prefixed IDs
        const prev = start > 0 ? text[start - 1] : '';
        const next = end < text.length ? text[end] : '';
        if (/[A-Za-z.]/.test(prev) || /[A-Za-z.]/.test(next)) continue;

        candidates.push({
          type: ENTITY_TYPES.AADHAAR,
          start,
          end,
          value: m[0],
          normalized: m[0].replace(/[\s-]/g, ''),
          validation: '12-digit Aadhaar Format',
        });
      }
    }

    // 4. Indian PAN (5 letters + 4 digits + 1 letter)
    if (enabledTypes.PAN) {
      const panRegex = /\b[A-Za-z]{5}\d{4}[A-Za-z]\b/g;
      let m;
      while ((m = panRegex.exec(text)) !== null) {
        const start = m.index;
        const end = start + m[0].length;
        const prev = start > 0 ? text[start - 1] : '';
        const next = end < text.length ? text[end] : '';
        if (!isWordOrBoundaryChar(prev) || !isWordOrBoundaryChar(next)) continue;

        candidates.push({
          type: ENTITY_TYPES.PAN,
          start,
          end,
          value: m[0],
          normalized: m[0].toUpperCase(),
          validation: 'PAN [A-Z]{5}\\d{4}[A-Z]',
        });
      }
    }

    // 5. IPv4 Addresses (strict 0-255 octets, excluding version numbers like v1.2.3.4 or 5-part dotted strings)
    if (enabledTypes.IP_ADDRESS) {
      const ipv4Regex = /(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?:\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}/g;
      let m;
      while ((m = ipv4Regex.exec(text)) !== null) {
        const start = m.index;
        const end = start + m[0].length;
        const prev = start > 0 ? text[start - 1] : '';
        const next = end < text.length ? text[end] : '';
        // Reject partial matches inside longer numbers/dots or version tags like v1.2.3.4
        if (/[\d.A-Za-z]/.test(prev) || /[\d.A-Za-z]/.test(next)) continue;

        candidates.push({
          type: ENTITY_TYPES.IP_ADDRESS,
          start,
          end,
          value: m[0],
          normalized: m[0],
          validation: 'Valid IPv4',
        });
      }
    }

    // 6. Phone Numbers (Indian +91/0/10-digit mobile with 5-5 or 10-digit grouping, US/Intl formats)
    if (enabledTypes.PHONE) {
      const phoneRegex = /(?<![\dA-Za-z.])(?:\+91[\s.-]?|0)?[6-9]\d{4}[\s.-]?\d{5}(?![\d.-])|(?<![\dA-Za-z.])(?:\+\d{1,3}[\s.-]?)?(?:\(\d{2,4}\)[\s.-]?|\d{3}[\s.-])\d{3,4}[\s.-]\d{4}(?![\d.-])|(?<![\dA-Za-z.])\+\d{1,3}[\s.-]\d{2,4}[\s.-]\d{3,4}[\s.-]\d{4}(?![\d.-])/g;
      let m;
      while ((m = phoneRegex.exec(text)) !== null) {
        const raw = m[0];
        const start = m.index;
        const end = start + raw.length;
        if (!hasCleanNumericBoundary(text, start, end)) continue;

        const prev = start > 0 ? text[start - 1] : '';
        const next = end < text.length ? text[end] : '';
        if (/[A-Za-z.]/.test(prev) || /[A-Za-z.]/.test(next)) continue;

        // Reject ISO dates like 2026-11-27 or DD-MM-YYYY
        if (/^\d{4}-\d{2}-\d{2}$/.test(raw) || /^\d{2}-\d{2}-\d{4}$/.test(raw)) continue;

        const digits = raw.replace(/\D/g, '');
        if (digits.length < 10 || digits.length > 15) continue;

        // Avoid matching inside a rejected 16-digit numeric string (e.g. non-Luhn order ID)
        const insideRejectedCard = luhnRejected.some(
          (rej) => start >= rej.start && end <= rej.end
        );
        if (insideRejectedCard) continue;

        candidates.push({
          type: ENTITY_TYPES.PHONE,
          start,
          end,
          value: raw,
          normalized: normalizePhone(raw),
          validation: `${digits.length}-digit Phone`,
        });
      }
    }

    // Resolve overlaps deterministically: higher priority first, then longer span, then earlier start
    candidates.sort((a, b) => {
      const prioDiff = ENTITY_META[b.type].priority - ENTITY_META[a.type].priority;
      if (prioDiff !== 0) return prioDiff;
      const lenDiff = (b.end - b.start) - (a.end - a.start);
      if (lenDiff !== 0) return lenDiff;
      return a.start - b.start;
    });

    const accepted = [];
    for (const cand of candidates) {
      // Also prevent non-card types from slicing inside a Luhn-rejected 13-19 digit string
      if (
        (cand.type === ENTITY_TYPES.AADHAAR || cand.type === ENTITY_TYPES.PHONE) &&
        luhnRejected.some((rej) => cand.start >= rej.start && cand.end <= rej.end)
      ) {
        continue;
      }
      const overlaps = accepted.some(
        (existing) => cand.start < existing.end && cand.end > existing.start
      );
      if (!overlaps) {
        accepted.push(cand);
      }
    }

    // Sort accepted detections in document order
    accepted.sort((a, b) => a.start - b.start);

    const counts = createEmptyCounts();
    for (const item of accepted) {
      counts.total += 1;
      counts[item.type] += 1;
    }

    return {
      entities: accepted,
      counts,
      luhnRejected,
    };
  }

  function normalizePhone(raw) {
    const digits = raw.replace(/\D/g, '');
    // Normalize +91XXXXXXXXXX and 0XXXXXXXXXX to last 10 digits for Indian mobile consistency
    if (digits.length === 12 && digits.startsWith('91')) {
      return digits.slice(2);
    }
    if (digits.length === 11 && digits.startsWith('0')) {
      return digits.slice(1);
    }
    return digits;
  }

  function createEmptyCounts() {
    return {
      total: 0,
      EMAIL: 0,
      CREDIT_CARD: 0,
      AADHAAR: 0,
      PAN: 0,
      IP_ADDRESS: 0,
      PHONE: 0,
    };
  }

  /**
   * Apply partial masking preserving trailing/structural context for human verification.
   */
  function partialMaskValue(entity) {
    const val = entity.value;
    switch (entity.type) {
      case ENTITY_TYPES.CREDIT_CARD:
      case ENTITY_TYPES.AADHAAR: {
        // Mask all digits except the last 4, preserving separators
        let digitCount = 0;
        const totalDigits = val.replace(/\D/g, '').length;
        const keepFrom = Math.max(0, totalDigits - 4);
        return val.replace(/\d/g, (d) => {
          const masked = digitCount < keepFrom ? 'X' : d;
          digitCount += 1;
          return masked;
        });
      }
      case ENTITY_TYPES.PHONE: {
        let digitCount = 0;
        const totalDigits = val.replace(/\D/g, '').length;
        const keepFrom = Math.max(0, totalDigits - 4);
        return val.replace(/\d/g, (d) => {
          const masked = digitCount < keepFrom ? 'X' : d;
          digitCount += 1;
          return masked;
        });
      }
      case ENTITY_TYPES.PAN: {
        // Keep first 2 chars and last 2 chars: ABXXXXXX4F
        if (val.length !== 10) return 'XXXXXXXXXX';
        return val.slice(0, 2) + 'XXXXXX' + val.slice(8);
      }
      case ENTITY_TYPES.EMAIL: {
        const atIdx = val.indexOf('@');
        if (atIdx <= 0) return '[REDACTED]';
        const local = val.slice(0, atIdx);
        const domain = val.slice(atIdx);
        const visible = local.slice(0, local.length > 2 ? 2 : 1);
        const stars = '*'.repeat(Math.max(3, local.length - visible.length));
        return visible + stars + domain;
      }
      case ENTITY_TYPES.IP_ADDRESS: {
        const parts = val.split('.');
        if (parts.length !== 4) return 'XXX.XXX.XXX.XXX';
        return `${parts[0]}.${parts[1]}.XXX.XXX`;
      }
      default:
        return '[REDACTED]';
    }
  }

  /**
   * Sanitize input text using one of the 3 required modes:
   * - full: [REDACTED] (or [REDACTED:TYPE] if options.typedFullMask is true)
   * - partial: Partial contextual masking (e.g., XXXX-XXXX-1234)
   * - pseudonym: Consistent placeholder mapping (e.g., USER_01, CARD_01)
   */
  function sanitizeText(text, options = {}) {
    const mode = options.mode || REDACTION_MODES.FULL;
    const typedFullMask = Boolean(options.typedFullMask);
    const detection = detectEntities(text, options);
    const { entities, counts, luhnRejected } = detection;

    if (!text || entities.length === 0) {
      return {
        originalText: text || '',
        sanitizedText: text || '',
        mode,
        entities: [],
        counts,
        luhnRejected,
        pseudonymMap: [],
      };
    }

    const typeCounters = {};
    const keyToPlaceholder = new Map();
    const pseudonymDetails = new Map();

    // First pass for consistent pseudonymization or uniform replacement calculation
    const enrichedEntities = entities.map((entity) => {
      let replacement;
      if (mode === REDACTION_MODES.FULL) {
        replacement = typedFullMask ? `[REDACTED:${entity.type}]` : '[REDACTED]';
      } else if (mode === REDACTION_MODES.PARTIAL) {
        replacement = partialMaskValue(entity);
      } else if (mode === REDACTION_MODES.PSEUDONYM) {
        const mapKey = `${entity.type}::${entity.normalized}`;
        if (!keyToPlaceholder.has(mapKey)) {
          const nextNum = (typeCounters[entity.type] || 0) + 1;
          typeCounters[entity.type] = nextNum;
          const prefix = ENTITY_META[entity.type].pseudoPrefix;
          const placeholder = `${prefix}_${String(nextNum).padStart(2, '0')}`;
          keyToPlaceholder.set(mapKey, placeholder);
          pseudonymDetails.set(placeholder, {
            placeholder,
            type: entity.type,
            originalSample: entity.value,
            normalized: entity.normalized,
            occurrences: 0,
          });
        }
        replacement = keyToPlaceholder.get(mapKey);
        pseudonymDetails.get(replacement).occurrences += 1;
      } else {
        replacement = '[REDACTED]';
      }

      return {
        ...entity,
        replacement,
      };
    });

    // Build sanitized output in one linear pass
    let cursor = 0;
    const chunks = [];
    let outOffset = 0;

    const finalEntities = enrichedEntities.map((entity) => {
      const prefix = text.slice(cursor, entity.start);
      chunks.push(prefix);
      outOffset += prefix.length;

      const sanitizedStart = outOffset;
      chunks.push(entity.replacement);
      outOffset += entity.replacement.length;
      const sanitizedEnd = outOffset;

      cursor = entity.end;
      return {
        ...entity,
        sanitizedStart,
        sanitizedEnd,
      };
    });
    chunks.push(text.slice(cursor));

    return {
      originalText: text,
      sanitizedText: chunks.join(''),
      mode,
      entities: finalEntities,
      counts,
      luhnRejected,
      pseudonymMap: Array.from(pseudonymDetails.values()),
    };
  }

  return {
    ENTITY_TYPES,
    ENTITY_META,
    REDACTION_MODES,
    isValidLuhn,
    detectEntities,
    partialMaskValue,
    sanitizeText,
  };
});
