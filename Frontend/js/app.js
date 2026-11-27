(function () {
  'use strict';

  const {
    ENTITY_META,
    REDACTION_MODES,
    sanitizeText,
  } = window.PiiSanitizer;
  const { SAMPLES, DEFAULT_SAMPLE_ID } = window.PiiSamples;

  const state = {
    rawText: '',
    fileName: null,
    mode: REDACTION_MODES.FULL,
    typedFullMask: false,
    enabledTypes: {
      EMAIL: true,
      PHONE: true,
      IP_ADDRESS: true,
      PAN: true,
      AADHAAR: true,
      CREDIT_CARD: true,
    },
    lastResult: null,
    syncScroll: true,
    inputCollapsed: false,
  };

  // DOM Elements
  const els = {
    rawInput: document.getElementById('rawInput'),
    fileInput: document.getElementById('fileInput'),
    dropZone: document.getElementById('dropZone'),
    fileMetaBadge: document.getElementById('fileMetaBadge'),
    btnLoadSample: document.getElementById('btnLoadSample'),
    samplePresetSelect: document.getElementById('samplePresetSelect'),
    btnClear: document.getElementById('btnClear'),
    btnThemeToggle: document.getElementById('btnThemeToggle'),
    iconSun: document.getElementById('iconSun'),
    iconMoon: document.getElementById('iconMoon'),
    modeButtons: document.querySelectorAll('.mode-btn'),
    chkTypedFullMask: document.getElementById('chkTypedFullMask'),
    typedFullMaskOption: document.getElementById('typedFullMaskOption'),
    filterCheckboxes: document.querySelectorAll('#categoryFilters input[type="checkbox"]'),
    luhnGuardBadge: document.getElementById('luhnGuardBadge'),
    statTotal: document.getElementById('statTotal'),
    statUnique: document.getElementById('statUnique'),
    statLuhnValid: document.getElementById('statLuhnValid'),
    statLuhnRejected: document.getElementById('statLuhnRejected'),
    statLines: document.getElementById('statLines'),
    btnCopyOutput: document.getElementById('btnCopyOutput'),
    btnDownloadSanitized: document.getElementById('btnDownloadSanitized'),
    btnDownloadAuditJson: document.getElementById('btnDownloadAuditJson'),
    btnToggleInput: document.getElementById('btnToggleInput'),
    inputEditorWrapper: document.getElementById('inputEditorWrapper'),
    chkSyncScroll: document.getElementById('chkSyncScroll'),
    diffOriginal: document.getElementById('diffOriginal'),
    diffSanitized: document.getElementById('diffSanitized'),
    origCharCount: document.getElementById('origCharCount'),
    sanitizedCharCount: document.getElementById('sanitizedCharCount'),
    activeModeLabel: document.getElementById('activeModeLabel'),
    tabButtons: document.querySelectorAll('.tab-btn'),
    tabPanels: document.querySelectorAll('.tab-panel'),
    tabAuditCount: document.getElementById('tabAuditCount'),
    tabPseudoCount: document.getElementById('tabPseudoCount'),
    tabLuhnCount: document.getElementById('tabLuhnCount'),
    auditTableBody: document.getElementById('auditTableBody'),
    pseudoTableBody: document.getElementById('pseudoTableBody'),
    luhnTableBody: document.getElementById('luhnTableBody'),
    csvPreviewContainer: document.getElementById('csvPreviewContainer'),
    toast: document.getElementById('toast'),
  };

  let toastTimer = null;
  function showToast(message) {
    els.toast.textContent = message;
    els.toast.classList.add('show');
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => {
      els.toast.classList.remove('show');
    }, 2400);
  }

  function escapeHtml(str) {
    return str
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;');
  }

  function getLineNumberAt(text, index) {
    let line = 1;
    for (let i = 0; i < index && i < text.length; i++) {
      if (text.charCodeAt(i) === 10) line += 1;
    }
    return line;
  }

  /**
   * Split text + entity spans into per-line fragments for crisp line-numbered diff rendering.
   */
  function buildLineSegments(text, entities, isSanitized) {
    const lines = text.split('\n');
    const lineStartOffsets = [];
    let acc = 0;
    for (let i = 0; i < lines.length; i++) {
      lineStartOffsets.push(acc);
      acc += lines[i].length + 1; // +1 for '\n'
    }

    return lines.map((lineText, lineIdx) => {
      const lineStart = lineStartOffsets[lineIdx];
      const lineEnd = lineStart + lineText.length;
      const lineEntities = entities.filter((ent) => {
        const s = isSanitized ? ent.sanitizedStart : ent.start;
        const e = isSanitized ? ent.sanitizedEnd : ent.end;
        return s >= lineStart && e <= lineEnd;
      });

      if (lineEntities.length === 0) {
        return {
          lineNumber: lineIdx + 1,
          changed: false,
          html: escapeHtml(lineText) || '&nbsp;',
        };
      }

      let cursor = lineStart;
      const parts = [];
      for (const ent of lineEntities) {
        const s = isSanitized ? ent.sanitizedStart : ent.start;
        const e = isSanitized ? ent.sanitizedEnd : ent.end;
        if (s > cursor) {
          parts.push(escapeHtml(text.slice(cursor, s)));
        }
        const sliceText = text.slice(s, e);
        if (isSanitized) {
          const title = `${ENTITY_META[ent.type].label}: ${ent.value} -> ${ent.replacement}`;
          parts.push(
            `<span class="sanitized-mark" title="${escapeHtml(title)}">${escapeHtml(sliceText)}</span>`
          );
        } else {
          const shortTag = ENTITY_META[ent.type].shortLabel;
          const title = `${ENTITY_META[ent.type].label} (${ent.validation}) -> ${ent.replacement}`;
          parts.push(
            `<span class="pii-mark pii-${ent.type}" title="${escapeHtml(title)}">${escapeHtml(sliceText)}<span class="pii-tag">${shortTag}</span></span>`
          );
        }
        cursor = e;
      }
      if (cursor < lineEnd) {
        parts.push(escapeHtml(text.slice(cursor, lineEnd)));
      }

      return {
        lineNumber: lineIdx + 1,
        changed: true,
        html: parts.join('') || '&nbsp;',
      };
    });
  }

  function renderDiffPanes(result) {
    if (!state.rawText) {
      els.diffOriginal.innerHTML =
        '<div class="empty-state">No text loaded yet. Click <strong>Load Sample Noisy Text</strong> or paste content above.</div>';
      els.diffSanitized.innerHTML =
        '<div class="empty-state">Sanitized output will appear here in real time.</div>';
      els.origCharCount.textContent = '0 chars';
      els.sanitizedCharCount.textContent = '0 chars';
      return;
    }

    const origLines = buildLineSegments(result.originalText, result.entities, false);
    const sanLines = buildLineSegments(result.sanitizedText, result.entities, true);

    els.diffOriginal.innerHTML = origLines
      .map(
        (l) =>
          `<div class="diff-line ${l.changed ? 'line-changed' : ''}"><span class="line-num">${l.lineNumber}</span><span class="line-content">${l.html}</span></div>`
      )
      .join('');

    els.diffSanitized.innerHTML = sanLines
      .map(
        (l) =>
          `<div class="diff-line ${l.changed ? 'line-changed' : ''}"><span class="line-num">${l.lineNumber}</span><span class="line-content">${l.html}</span></div>`
      )
      .join('');

    els.origCharCount.textContent = `${result.originalText.length.toLocaleString()} chars`;
    els.sanitizedCharCount.textContent = `${result.sanitizedText.length.toLocaleString()} chars`;
  }

  function renderStats(result) {
    const counts = result.counts;
    els.statTotal.textContent = counts.total;
    const uniqueSet = new Set(result.entities.map((e) => `${e.type}::${e.normalized}`));
    els.statUnique.textContent = uniqueSet.size;
    els.statLuhnValid.textContent = counts.CREDIT_CARD;
    els.statLuhnRejected.textContent = result.luhnRejected.length;
    els.statLines.textContent = state.rawText ? state.rawText.split('\n').length : 0;

    document.querySelectorAll('[data-count]').forEach((badge) => {
      const type = badge.getAttribute('data-count');
      badge.textContent = counts[type] || 0;
    });

    const rejectedCount = result.luhnRejected.length;
    els.luhnGuardBadge.textContent = `Luhn Guard: ${rejectedCount} false positive${rejectedCount === 1 ? '' : 's'} blocked`;

    const hasContent = state.rawText.length > 0;
    els.btnCopyOutput.disabled = !hasContent;
    els.btnDownloadSanitized.disabled = !hasContent;
    els.btnDownloadAuditJson.disabled = result.entities.length === 0;
  }

  function renderInspectorTables(result) {
    // 1. Audit Log Table
    els.tabAuditCount.textContent = result.entities.length;
    if (result.entities.length === 0) {
      els.auditTableBody.innerHTML =
        '<tr><td colspan="6" class="empty-cell">No PII entities detected in the current input.</td></tr>';
    } else {
      els.auditTableBody.innerHTML = result.entities
        .map((ent, idx) => {
          const line = getLineNumberAt(result.originalText, ent.start);
          const meta = ENTITY_META[ent.type];
          return `<tr>
            <td>${idx + 1}</td>
            <td>L${line}</td>
            <td><span class="cat-badge pii-${ent.type}">${meta.label}</span></td>
            <td><code>${escapeHtml(ent.value)}</code></td>
            <td>${escapeHtml(ent.validation)}</td>
            <td><span class="sanitized-mark">${escapeHtml(ent.replacement)}</span></td>
          </tr>`;
        })
        .join('');
    }

    // 2. Pseudonym Map Table
    els.tabPseudoCount.textContent = result.pseudonymMap.length;
    if (state.mode !== REDACTION_MODES.PSEUDONYM) {
      els.pseudoTableBody.innerHTML =
        '<tr><td colspan="4" class="empty-cell">Switch to <strong>Consistent Pseudonym</strong> mode to generate and inspect placeholder mappings.</td></tr>';
    } else if (result.pseudonymMap.length === 0) {
      els.pseudoTableBody.innerHTML =
        '<tr><td colspan="4" class="empty-cell">No entities mapped yet.</td></tr>';
    } else {
      els.pseudoTableBody.innerHTML = result.pseudonymMap
        .map((entry) => {
          const meta = ENTITY_META[entry.type];
          return `<tr>
            <td><span class="sanitized-mark">${escapeHtml(entry.placeholder)}</span></td>
            <td><span class="cat-badge pii-${entry.type}">${meta.label}</span></td>
            <td><code>${escapeHtml(entry.originalSample)}</code></td>
            <td>${entry.occurrences}</td>
          </tr>`;
        })
        .join('');
    }

    // 3. Luhn Rejected Table
    els.tabLuhnCount.textContent = result.luhnRejected.length;
    if (result.luhnRejected.length === 0) {
      els.luhnTableBody.innerHTML =
        '<tr><td colspan="4" class="empty-cell">No 13–19 digit non-Luhn strings encountered.</td></tr>';
    } else {
      els.luhnTableBody.innerHTML = result.luhnRejected
        .map((rej, idx) => {
          const line = getLineNumberAt(result.originalText, rej.start);
          return `<tr>
            <td>${idx + 1}</td>
            <td>L${line}</td>
            <td><code>${escapeHtml(rej.value)}</code></td>
            <td>Ignored (${escapeHtml(rej.reason)})</td>
          </tr>`;
        })
        .join('');
    }

    // 4. CSV Table Preview
    renderCsvPreview(result);
  }

  /**
   * Minimal RFC-4180-safe CSV line parser for tabular diff inspection.
   */
  function parseCsvRows(text) {
    const lines = text.trim().split(/\r?\n/).filter(Boolean);
    return lines.map((line) => {
      const cells = [];
      let current = '';
      let inQuotes = false;
      for (let i = 0; i < line.length; i++) {
        const ch = line[i];
        if (ch === '"') {
          if (inQuotes && line[i + 1] === '"') {
            current += '"';
            i += 1;
          } else {
            inQuotes = !inQuotes;
          }
        } else if (ch === ',' && !inQuotes) {
          cells.push(current);
          current = '';
        } else {
          current += ch;
        }
      }
      cells.push(current);
      return cells;
    });
  }

  function renderCsvPreview(result) {
    const isCsvLike =
      (state.fileName && state.fileName.toLowerCase().endsWith('.csv')) ||
      (state.rawText.includes(',') && state.rawText.trim().split('\n').length >= 2);

    if (!state.rawText || !isCsvLike) {
      els.csvPreviewContainer.innerHTML =
        '<p class="empty-cell">Load a <code>.csv</code> file or choose <strong>Customer Export (.csv)</strong> from the sample selector to inspect cell-level diffs.</p>';
      return;
    }

    const origRows = parseCsvRows(result.originalText);
    const sanRows = parseCsvRows(result.sanitizedText);
    if (origRows.length === 0) return;

    const headerCells = origRows[0];
    const bodyRows = origRows.slice(1, 51); // cap preview at 50 rows for snappy DOM

    const thead = `<thead><tr><th>Row</th>${headerCells
      .map((h) => `<th>${escapeHtml(h)}</th>`)
      .join('')}</tr></thead>`;

    const tbody = bodyRows
      .map((row, rIdx) => {
        const sanRow = sanRows[rIdx + 1] || [];
        const tds = headerCells.map((_, cIdx) => {
          const origCell = row[cIdx] ?? '';
          const sanCell = sanRow[cIdx] ?? origCell;
          if (origCell !== sanCell) {
            return `<td><div><code class="muted-text">${escapeHtml(origCell)}</code></div><div><span class="sanitized-mark">${escapeHtml(sanCell)}</span></div></td>`;
          }
          return `<td><code>${escapeHtml(sanCell)}</code></td>`;
        });
        return `<tr><td>${rIdx + 1}</td>${tds.join('')}</tr>`;
      })
      .join('');

    els.csvPreviewContainer.innerHTML = `<table class="data-table">${thead}<tbody>${tbody}</tbody></table>`;
  }

  function runSanitization() {
    const result = sanitizeText(state.rawText, {
      mode: state.mode,
      typedFullMask: state.typedFullMask,
      enabledTypes: state.enabledTypes,
    });
    state.lastResult = result;

    renderStats(result);
    renderDiffPanes(result);
    renderInspectorTables(result);
  }

  function setInputContent(text, sourceLabel, fileName = null) {
    state.rawText = text;
    state.fileName = fileName;
    els.rawInput.value = text;
    els.fileMetaBadge.textContent = sourceLabel;
    runSanitization();
  }

  function handleFile(file) {
    if (!file) return;
    const validExt = /\.(txt|csv)$/i.test(file.name);
    if (!validExt && file.type && !file.type.startsWith('text/')) {
      showToast('Please upload a .txt or .csv file.');
      return;
    }
    const reader = new FileReader();
    reader.onload = (e) => {
      const content = String(e.target.result || '');
      const kb = (file.size / 1024).toFixed(1);
      setInputContent(content, `${file.name} (${kb} KB)`, file.name);
      showToast(`Loaded ${file.name} locally in browser.`);
    };
    reader.readAsText(file);
  }

  function getDownloadFileName() {
    if (!state.fileName) {
      return 'sanitized_output.txt';
    }
    const dotIdx = state.fileName.lastIndexOf('.');
    if (dotIdx === -1) return `${state.fileName}_sanitized.txt`;
    const base = state.fileName.slice(0, dotIdx);
    const ext = state.fileName.slice(dotIdx);
    return `${base}_sanitized${ext}`;
  }

  function downloadBlob(content, filename, mimeType) {
    const blob = new Blob([content], { type: mimeType });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
  }

  // Event Bindings
  els.rawInput.addEventListener('input', (e) => {
    state.rawText = e.target.value;
    if (!state.fileName) {
      els.fileMetaBadge.textContent = state.rawText ? 'Manual Paste' : 'Empty';
    }
    runSanitization();
  });

  els.btnLoadSample.addEventListener('click', () => {
    const presetId = els.samplePresetSelect.value || DEFAULT_SAMPLE_ID;
    const sample = SAMPLES[presetId] || SAMPLES[DEFAULT_SAMPLE_ID];
    setInputContent(sample.content, `Sample: ${sample.fileName}`, sample.fileName);
    showToast(`Loaded sample: ${sample.name}`);
  });

  els.samplePresetSelect.addEventListener('change', () => {
    const presetId = els.samplePresetSelect.value;
    const sample = SAMPLES[presetId];
    if (sample) {
      setInputContent(sample.content, `Sample: ${sample.fileName}`, sample.fileName);
      showToast(`Switched sample to ${sample.name}`);
    }
  });

  els.fileInput.addEventListener('change', (e) => {
    const file = e.target.files && e.target.files[0];
    handleFile(file);
    els.fileInput.value = '';
  });

  // Drag & Drop support
  ['dragenter', 'dragover'].forEach((evt) => {
    els.dropZone.addEventListener(evt, (e) => {
      e.preventDefault();
      els.dropZone.classList.add('drag-over');
    });
  });

  ['dragleave', 'drop'].forEach((evt) => {
    els.dropZone.addEventListener(evt, (e) => {
      e.preventDefault();
      els.dropZone.classList.remove('drag-over');
    });
  });

  els.dropZone.addEventListener('drop', (e) => {
    const file = e.dataTransfer && e.dataTransfer.files && e.dataTransfer.files[0];
    handleFile(file);
  });

  els.btnClear.addEventListener('click', () => {
    setInputContent('', 'Empty', null);
    showToast('Workspace cleared.');
  });

  // Mode switching
  const MODE_LABELS = {
    full: 'Full Mask',
    partial: 'Partial Mask',
    pseudonym: 'Consistent Pseudonym',
  };

  els.modeButtons.forEach((btn) => {
    btn.addEventListener('click', () => {
      const mode = btn.getAttribute('data-mode');
      state.mode = mode;
      els.modeButtons.forEach((b) => {
        const active = b === btn;
        b.classList.toggle('active', active);
        b.setAttribute('aria-pressed', active ? 'true' : 'false');
      });
      els.typedFullMaskOption.classList.toggle('hidden', mode !== REDACTION_MODES.FULL);
      els.activeModeLabel.textContent = MODE_LABELS[mode] || mode;
      runSanitization();
    });
  });

  els.chkTypedFullMask.addEventListener('change', (e) => {
    state.typedFullMask = e.target.checked;
    runSanitization();
  });

  els.filterCheckboxes.forEach((chk) => {
    chk.addEventListener('change', (e) => {
      const type = e.target.getAttribute('data-type');
      state.enabledTypes[type] = e.target.checked;
      runSanitization();
    });
  });

  // Exports
  els.btnCopyOutput.addEventListener('click', async () => {
    if (!state.lastResult) return;
    try {
      await navigator.clipboard.writeText(state.lastResult.sanitizedText);
      showToast('Sanitized output copied to clipboard.');
    } catch {
      showToast('Clipboard permission denied; use Download instead.');
    }
  });

  els.btnDownloadSanitized.addEventListener('click', () => {
    if (!state.lastResult) return;
    const filename = getDownloadFileName();
    const mime = filename.endsWith('.csv') ? 'text/csv;charset=utf-8' : 'text/plain;charset=utf-8';
    downloadBlob(state.lastResult.sanitizedText, filename, mime);
    showToast(`Downloaded ${filename}`);
  });

  els.btnDownloadAuditJson.addEventListener('click', () => {
    if (!state.lastResult) return;
    const payload = {
      generatedAt: new Date().toISOString(),
      mode: state.lastResult.mode,
      counts: state.lastResult.counts,
      luhnRejectedCount: state.lastResult.luhnRejected.length,
      entities: state.lastResult.entities.map((e) => ({
        type: e.type,
        start: e.start,
        end: e.end,
        validation: e.validation,
        replacement: e.replacement,
      })),
    };
    downloadBlob(JSON.stringify(payload, null, 2), 'sanitization_audit_report.json', 'application/json');
    showToast('Downloaded sanitization_audit_report.json');
  });

  // Input collapse toggle
  els.btnToggleInput.addEventListener('click', () => {
    state.inputCollapsed = !state.inputCollapsed;
    els.inputEditorWrapper.classList.toggle('hidden', state.inputCollapsed);
    els.btnToggleInput.textContent = state.inputCollapsed ? 'Expand Editor' : 'Collapse Editor';
  });

  // Synchronized Scrolling between Diff Panes
  let isSyncingLeft = false;
  let isSyncingRight = false;

  els.chkSyncScroll.addEventListener('change', (e) => {
    state.syncScroll = e.target.checked;
  });

  els.diffOriginal.addEventListener('scroll', () => {
    if (!state.syncScroll || isSyncingLeft) return;
    isSyncingRight = true;
    els.diffSanitized.scrollTop = els.diffOriginal.scrollTop;
    els.diffSanitized.scrollLeft = els.diffOriginal.scrollLeft;
    requestAnimationFrame(() => {
      isSyncingRight = false;
    });
  });

  els.diffSanitized.addEventListener('scroll', () => {
    if (!state.syncScroll || isSyncingRight) return;
    isSyncingLeft = true;
    els.diffOriginal.scrollTop = els.diffSanitized.scrollTop;
    els.diffOriginal.scrollLeft = els.diffSanitized.scrollLeft;
    requestAnimationFrame(() => {
      isSyncingLeft = false;
    });
  });

  // Tabs
  els.tabButtons.forEach((btn) => {
    btn.addEventListener('click', () => {
      const targetTab = btn.getAttribute('data-tab');
      els.tabButtons.forEach((b) => {
        const active = b === btn;
        b.classList.toggle('active', active);
        b.setAttribute('aria-selected', active ? 'true' : 'false');
      });
      els.tabPanels.forEach((panel) => {
        panel.classList.toggle('active', panel.id === `panel-${targetTab}`);
      });
    });
  });

  // Theme Toggle
  els.btnThemeToggle.addEventListener('click', () => {
    const html = document.documentElement;
    const next = html.getAttribute('data-theme') === 'dark' ? 'light' : 'dark';
    html.setAttribute('data-theme', next);
    els.iconSun.classList.toggle('hidden', next === 'light');
    els.iconMoon.classList.toggle('hidden', next === 'dark');
  });

  // Initialize cleanly
  runSanitization();
})();

