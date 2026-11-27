# Prompt & Engineering Log — PII Shield

## Project Overview
**PII Shield** is a 100% client-side, zero-network data sanitization workbench built for logs, resumes, support tickets, clinical notes, and CSV exports.

---

## Prompt & Iteration Log

### Iteration 1 — Requirements & Privacy Architecture
**Goal:** Ensure zero data leaves the user's browser while supporting both raw text pasting and `.txt`/`.csv` file uploads.

**Design Decisions:**
- Pure client-side HTML5, CSS3, and modular JavaScript (`Frontend/js/sanitizer.js`, `Frontend/js/samples.js`, `Frontend/js/app.js`) with zero external CDNs, zero third-party APIs, and zero backend calls.
- File ingestion via browser `FileReader` API (supports click-to-upload and drag-and-drop).
- Export via in-memory `Blob` URLs (`URL.createObjectURL`), preserving `.txt` or `.csv` file extensions.

---

### Iteration 2 — Pattern Detection & Luhn Validation Guardrails
**Goal:** Accurately detect Emails, Phone Numbers, IP Addresses, Indian PAN, Indian Aadhaar, and Credit Card Numbers without false positives on random 16-digit strings, dates, or version tags.

**Implemented Logic (`Frontend/js/sanitizer.js`):**
1. **Email (`EMAIL`)**: Matches standard email addresses (`\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b`).
2. **Credit Card (`CREDIT_CARD`)**: Matches 13–19 digit sequences (continuous, 4-4-4-4 grouped, or 4-6-5 Amex grouped) and validates every candidate with `isValidLuhn()`.
   - Rejects repeated-digit sequences (e.g., `0000000000000000`).
   - Records rejected 13–19 digit candidates in `luhnRejected` so users can verify why order/tracking numbers like `4532-0155-7890-1234` or `9876543210987654` were preserved.
   - Numeric boundary guards prevent lower-priority detectors (`AADHAAR`, `PHONE`) from slicing substrings out of rejected 16-digit numbers.
3. **Indian Aadhaar (`AADHAAR`)**: Matches 12-digit `XXXX XXXX XXXX`, `XXXX-XXXX-XXXX`, or continuous `[2-9]\d{11}` formats with numeric boundary checks.
4. **Indian PAN (`PAN`)**: Matches `[A-Za-z]{5}\d{4}[A-Za-z]` with strict word-boundary checks.
5. **IPv4 Address (`IP_ADDRESS`)**: Enforces valid `0–255` octets and rejects adjacent dots/letters (e.g. `v2.14.0.1` or `999.168.1.1`).
6. **Phone Numbers (`PHONE`)**: Supports Indian `+91` / `0` / 10-digit mobiles (`+91 98765 43210`, `9876543210`) and international grouped numbers (`(415) 890-4312`, `+1-212-555-0184`), while ignoring ISO dates (`2026-11-27`).
7. **Deterministic Overlap Resolution**: Candidates are ranked by specificity priority (`EMAIL > CREDIT_CARD > AADHAAR > PAN > IP_ADDRESS > PHONE`), then span length.

---

### Iteration 3 — Three Redaction Modes & Consistent Pseudonymization
**Goal:** Support Full Mask, Partial Mask, and Consistent Pseudonymization with identical mapping across recurring entities.

**Implemented Modes:**
- **Full Mask (`full`)**: Replaces entities with `[REDACTED]` (with an optional toggle for `[REDACTED:TYPE]`).
- **Partial Mask (`partial`)**: Preserves verification context per type:
  - Credit Card / Aadhaar / Phone: Masks leading digits with `X` while keeping the last 4 digits and separators (`XXXX-XXXX-XXXX-1230`, `XXXX-XXXX-7042`, `+XX XXXXX X3210`).
  - Email: Keeps initial prefix + domain (`ar**********@fintech.in`).
  - PAN: Keeps first 2 and last 2 characters (`ABXXXXXX4F`).
  - IPv4: Keeps network prefix and masks host octets (`192.168.XXX.XXX`).
- **Consistent Pseudonymization (`pseudonym`)**: Normalizes emails (lowercase), PAN (uppercase), and phone/Aadhaar/card numbers (digits-only, stripping `+91`/`0` prefixes on Indian 10-digit mobiles) so recurring entities across different formats consistently map to `USER_01`, `CARD_01`, `PAN_01`, `AADHAAR_01`, `IP_01`, `PHONE_01`.

---

### Iteration 4 — Side-by-Side Diff, Audit Tables & Automated Verification
**Goal:** Provide instant visual auditing, sample data loading, CSV previewing, and automated unit tests.

**Implemented Deliverables:**
- **1-Click Sample Loader**: Loads noisy support logs, clinical intake notes, or CSV exports containing both valid PII and non-Luhn false-positive traps.
- **Live Side-by-Side Diff View**: Line-numbered original (color-coded by entity) vs. sanitized output with synchronized scrolling.
- **Audit & Export**: Live entity count cards, Luhn-rejected inspector, Pseudonym Map table, CSV row-by-row diff table, 1-click Copy, 1-click Sanitized File Download, and JSON Audit Report export.
- **Automated Tests (`Frontend/tests/sanitizer.test.js`)**: Verified via `node --test`.

