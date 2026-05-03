/**
 * SOC Toolkit Web — Main JS
 * Handles IOC input, analysis, results rendering
 */

(function () {
  'use strict';

  // ── DOM refs ─────────────────────────────────────────────────────────────
  const iocInput      = document.getElementById('iocInput');
  const iocTypeBadge  = document.getElementById('iocTypeBadge');
  const analyzeBtn    = document.getElementById('analyzeBtn');
  const clearBtn      = document.getElementById('clearBtn');
  const inputError    = document.getElementById('inputError');
  const resultsPanel  = document.getElementById('resultsPanel');
  const emptyState    = document.getElementById('emptyState');
  const progressWrap  = document.getElementById('progressWrap');
  const progressBar   = document.getElementById('progressBar');
  const progressLabel = document.getElementById('progressLabel');
  const summaryIoc    = document.getElementById('summaryIoc');
  const summaryType   = document.getElementById('summaryType');
  const statTotal     = document.getElementById('statTotal');
  const statHits      = document.getElementById('statHits');
  const statMalicious = document.getElementById('statMalicious');
  const verdictBadge  = document.getElementById('verdictBadge');
  const verdictIcon   = document.getElementById('verdictIcon');
  const verdictText   = document.getElementById('verdictText');
  const resultsBody   = document.getElementById('resultsBody');
  const enrichPanel   = document.getElementById('enrichmentPanel');
  const enrichGrid    = document.getElementById('enrichmentGrid');
  const resultTs      = document.getElementById('resultTimestamp');
  const copyBtn       = document.getElementById('copyBtn');
  const newBtn        = document.getElementById('newBtn');

  // Last report for copy functionality
  let lastReport = null;

  // ── Type detection (debounced) ────────────────────────────────────────────
  const TYPE_LABELS = {
    ip: 'IPv4', domain: 'DOMAIN', url: 'URL',
    md5: 'MD5', sha1: 'SHA1', sha256: 'SHA256',
    email: 'EMAIL', unknown: 'UNKNOWN',
  };

  let detectTimer = null;
  iocInput.addEventListener('input', () => {
    const val = iocInput.value.trim();
    clearBtn.style.display = val ? '' : 'none';
    inputError.textContent = '';

    clearTimeout(detectTimer);
    if (!val) { iocTypeBadge.textContent = 'AUTO'; return; }
    detectTimer = setTimeout(async () => {
      try {
        const res = await fetch('/api/detect', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ ioc: val }),
        });
        const data = await res.json();
        iocTypeBadge.textContent = TYPE_LABELS[data.type] || 'AUTO';
      } catch (_) { /* silently ignore */ }
    }, 300);
  });

  // ── Clear button ─────────────────────────────────────────────────────────
  clearBtn.addEventListener('click', () => {
    iocInput.value = '';
    iocTypeBadge.textContent = 'AUTO';
    clearBtn.style.display = 'none';
    inputError.textContent = '';
    iocInput.focus();
  });

  // ── Example hint pills ────────────────────────────────────────────────────
  document.querySelectorAll('.hint-pill').forEach(pill => {
    pill.addEventListener('click', () => {
      const val = pill.dataset.value;
      iocInput.value = val;
      clearBtn.style.display = 'none';
      iocInput.dispatchEvent(new Event('input'));
    });
  });

  // ── Analyze button & Enter key ────────────────────────────────────────────
  analyzeBtn.addEventListener('click', doAnalyze);
  iocInput.addEventListener('keydown', (e) => {
    if (e.key === 'Enter') doAnalyze();
  });

  // ── New lookup ────────────────────────────────────────────────────────────
  newBtn.addEventListener('click', () => {
    resultsPanel.style.display = 'none';
    emptyState.style.display = '';
    iocInput.value = '';
    iocInput.focus();
    clearBtn.style.display = 'none';
    iocTypeBadge.textContent = 'AUTO';
    inputError.textContent = '';
    lastReport = null;
  });

  // ── Copy report ───────────────────────────────────────────────────────────
  copyBtn.addEventListener('click', () => {
    if (!lastReport) return;
    const text = buildTextReport(lastReport);
    navigator.clipboard.writeText(text).then(() => {
      copyBtn.textContent = '✓ COPIED';
      setTimeout(() => { copyBtn.textContent = '⎘ COPY REPORT'; }, 2000);
    });
  });

  // ── Main analysis flow ────────────────────────────────────────────────────
  async function doAnalyze() {
    const raw = iocInput.value.trim();
    inputError.textContent = '';

    if (!raw) {
      showError('Please enter an IOC to analyze.');
      return;
    }

    // UI: loading state
    analyzeBtn.disabled = true;
    analyzeBtn.querySelector('.btn-text').textContent = 'ANALYZING';
    emptyState.style.display = 'none';
    resultsPanel.style.display = '';
    resultsBody.innerHTML = '';
    enrichGrid.innerHTML = '';
    enrichPanel.style.display = 'none';
    progressWrap.style.display = '';
    progressLabel.textContent = 'Querying intelligence sources...';
    animateProgress();

    // Reset stats
    summaryIoc.textContent = '—';
    summaryType.textContent = '';
    statTotal.textContent = '—';
    statHits.textContent = '—';
    statMalicious.textContent = '—';
    verdictBadge.removeAttribute('data-level');
    verdictIcon.textContent = '';
    verdictText.textContent = '';
    resultTs.textContent = '';

    try {
      const res = await fetch('/api/analyze', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ ioc: raw }),
      });

      const data = await res.json();

      if (!res.ok) {
        showError(data.error || 'Analysis failed. Please try again.');
        resetLoadingState();
        return;
      }

      lastReport = data;
      renderResults(data);

    } catch (err) {
      showError('Network error. Please check your connection and try again.');
      resetLoadingState();
    }
  }

  // ── Render results ────────────────────────────────────────────────────────
  function renderResults(data) {
    progressWrap.style.display = 'none';

    // Summary bar
    summaryIoc.textContent = data.ioc;
    summaryType.textContent = (TYPE_LABELS[data.ioc_type] || data.ioc_type).toUpperCase();

    const results  = data.results || [];
    const hits     = results.filter(r => r.found);
    const malicious = results.filter(r => r.found && ['high','critical'].includes(r.threat_level));

    statTotal.textContent    = results.length;
    statHits.textContent     = hits.length;
    statMalicious.textContent = malicious.length;

    // Verdict
    const level = data.overall_threat_level || 'unknown';
    const VERDICT_ICONS = {
      clean: '✓', low: '▲', medium: '⚠', high: '⚠', critical: '✕', unknown: '?',
    };
    const VERDICT_LABELS = {
      clean: 'CLEAN', low: 'LOW RISK', medium: 'MEDIUM RISK',
      high: 'HIGH RISK', critical: 'CRITICAL', unknown: 'UNKNOWN',
    };
    verdictBadge.setAttribute('data-level', level);
    verdictIcon.textContent = VERDICT_ICONS[level] || '?';
    verdictText.textContent = VERDICT_LABELS[level] || 'UNKNOWN';

    // Timestamp
    const ts = data.timestamp ? new Date(data.timestamp) : new Date();
    resultTs.textContent = 'Analysis: ' + ts.toUTCString();

    // Table rows
    resultsBody.innerHTML = '';
    results.forEach((r, idx) => {
      const tr = document.createElement('tr');
      tr.className = 'row-enter';
      tr.style.animationDelay = (idx * 30) + 'ms';
      tr.innerHTML = buildResultRow(r);
      resultsBody.appendChild(tr);
    });

    // Enrichment section: extract rich geo/network data
    const geoProviders = ['IP-API', 'IPInfo', 'Shodan'];
    const enrichCards = [];
    results.forEach(r => {
      if (!r.found || !r.data || Object.keys(r.data).length === 0) return;
      if (geoProviders.includes(r.source)) {
        enrichCards.push({ title: r.source, data: r.data });
      }
    });

    if (enrichCards.length > 0) {
      enrichGrid.innerHTML = '';
      enrichCards.forEach(card => {
        const el = document.createElement('div');
        el.className = 'enrich-card';
        el.innerHTML = `<div class="enrich-card-title">${escHtml(card.title)}</div>` +
          Object.entries(card.data).map(([k, v]) =>
            `<div class="enrich-kv"><span class="enrich-key">${escHtml(k)}</span>: <span class="enrich-val">${escHtml(String(v))}</span></div>`
          ).join('');
        enrichGrid.appendChild(el);
      });
      enrichPanel.style.display = '';
    }

    resetLoadingState();
  }

  function buildResultRow(r) {
    // Status cell
    let statusHtml;
    if (r.error === 'not_configured') {
      statusHtml = `<span class="status-badge error">NOT CONFIGURED</span>`;
    } else if (r.error === 'timeout') {
      statusHtml = `<span class="status-badge error">TIMEOUT</span>`;
    } else if (r.error) {
      statusHtml = `<span class="status-badge error">PROVIDER ERROR</span>`;
    } else if (r.found) {
      statusHtml = `<span class="status-badge found">● FOUND</span>`;
    } else {
      statusHtml = `<span class="status-badge not-found">○ NOT FOUND</span>`;
    }

    // Threat level
    const lvl = r.threat_level || 'unknown';
    const THREAT_ICONS = { clean:'●', low:'▲', medium:'▲', high:'⚠', critical:'⚠', unknown:'○' };
    const threatHtml = `<span class="threat-badge ${lvl}">${THREAT_ICONS[lvl]||'?'} ${lvl.toUpperCase()}</span>`;

    // Details
    let detailsHtml = '';
    if (r.data && Object.keys(r.data).length > 0 && !r.error) {
      detailsHtml = Object.entries(r.data).slice(0, 5).map(([k, v]) => {
        const valStr = Array.isArray(v) ? v.join(', ') : String(v);
        const isCritical = ['true', '1'].includes(String(v).toLowerCase()) && ['is_proxy','is_hosting','malicious'].includes(k);
        const valClass = isCritical ? 'danger' : '';
        return `<span class="detail-kv"><span class="detail-key">${escHtml(k)}</span>: <span class="detail-val ${valClass}">${escHtml(valStr.slice(0, 80))}</span></span>`;
      }).join('');
    } else if (r.error === 'not_configured') {
      detailsHtml = `<span class="detail-kv"><span class="detail-key">info</span>: <span class="detail-val">Add API key in Settings to enable this provider</span></span>`;
    }

    // Time
    const timeHtml = r.response_time ? `${r.response_time}s` : '—';

    return `
      <td class="source-cell">${escHtml(r.source)}</td>
      <td>${statusHtml}</td>
      <td>${threatHtml}</td>
      <td class="details-cell">${detailsHtml || '<span style="opacity:.4">—</span>'}</td>
      <td class="time-cell">${escHtml(timeHtml)}</td>
    `;
  }

  // ── Progress animation ────────────────────────────────────────────────────
  let progressInterval = null;
  function animateProgress() {
    let pct = 0;
    clearInterval(progressInterval);
    progressBar.style.width = '0%';
    progressInterval = setInterval(() => {
      pct = Math.min(pct + Math.random() * 8, 88);
      progressBar.style.width = pct + '%';
    }, 200);
  }

  function stopProgress() {
    clearInterval(progressInterval);
    progressBar.style.width = '100%';
  }

  function resetLoadingState() {
    stopProgress();
    analyzeBtn.disabled = false;
    analyzeBtn.querySelector('.btn-text').textContent = 'ANALYZE';
  }

  // ── Helpers ───────────────────────────────────────────────────────────────
  function showError(msg) {
    inputError.textContent = '⚠ ' + msg;
    resultsPanel.style.display = 'none';
    emptyState.style.display = '';
  }

  function escHtml(str) {
    return String(str)
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  }

  function buildTextReport(data) {
    const lines = [
      '═══════════════════════════════════════════════════════════',
      ' SOC TOOLKIT — IOC ANALYSIS REPORT',
      '═══════════════════════════════════════════════════════════',
      `IOC:       ${data.ioc}`,
      `Type:      ${data.ioc_type}`,
      `Timestamp: ${data.timestamp}`,
      `Verdict:   ${data.overall_threat_level.toUpperCase()}`,
      '',
      '─── Results ────────────────────────────────────────────────',
    ];

    (data.results || []).forEach(r => {
      const status = r.error ? `[${r.error.toUpperCase()}]` : r.found ? '[FOUND]' : '[NOT FOUND]';
      const details = r.data ? Object.entries(r.data).slice(0, 3).map(([k, v]) => `${k}=${v}`).join(' | ') : '';
      lines.push(`${r.source.padEnd(18)} ${status.padEnd(16)} ${r.threat_level.toUpperCase().padEnd(10)} ${details}`);
    });

    lines.push('');
    lines.push('Generated by SOC Toolkit Web — Internal Use Only');
    return lines.join('\n');
  }

})();
