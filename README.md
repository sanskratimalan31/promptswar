# PII Shield — Client-Side Data Sanitization Tool

A browser-based, zero-server data sanitization workbench that detects, classifies, validates, and redacts sensitive Personally Identifiable Information (PII) entirely on the client side.

## Key Features
- **100% Client-Side Execution**: Runs entirely in browser memory with zero network calls. Supports pasting text or dragging/uploading `.txt` and `.csv` files.
- **Multi-Pattern Detection**:
  - Emails
  - Phone numbers (Indian `+91`/10-digit mobile & international formats)
  - IPv4 addresses (strict `0–255` octet validation, ignoring version strings like `v2.14.0.1`)
  - Indian PAN (`[A-Z]{5}\d{4}[A-Z]`)
  - Indian Aadhaar (`XXXX XXXX XXXX`, `XXXX-XXXX-XXXX`, 12-digit)
  - Credit Card numbers (13–19 digits with **Luhn checksum validation** to prevent false positives on random 16-digit IDs)
- **Three Redaction Modes**:
  1. **Full Mask** (`[REDACTED]` or optional `[REDACTED:TYPE]`)
  2. **Partial Mask** (`XXXX-XXXX-XXXX-1230`, `192.168.XXX.XXX`, `ar***@domain.com`)
  3. **Consistent Pseudonymization** (`USER_01`, `PAN_01`, `CARD_01` mapped consistently across the document)
- **Audit & Export**:
  - 1-click noisy sample loader (Support Log `.txt`, Clinical Note `.txt`, Customer Export `.csv`)
  - Live line-numbered side-by-side diff view with synchronized scrolling
  - Entity count breakdown, Luhn-rejected diagnostic table, Pseudonym mapping table, and CSV cell diff view
  - 1-click download for sanitized `.txt`/`.csv` output and audit report JSON

## Running Locally
1. **Open directly in browser**: Open `Frontend/index.html` in any modern browser, or serve locally:
   ```powershell
   cd Frontend
   python -m http.server 8080
   ```
   Then visit `http://localhost:8080`.
2. **Run unit tests** (requires Node.js 18+):
   ```powershell
   node --test Frontend/tests/sanitizer.test.js
   ```

