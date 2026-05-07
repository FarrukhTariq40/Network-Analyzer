// ─────────────────────────────────────────────
// NET_FINGERPRINT_EDU - Frontend Application
// Connects to Flask backend at /api/analyze & /api/compare
// ─────────────────────────────────────────────

const API_BASE = 'http://192.168.1.8:5000'; // Change to your Flask server URL

// ── State ──
let sessionSeconds = 0;
let captureMode = 'single';
let charts = {};
let captureTimer = null;

// ── Session Timer ──
setInterval(() => {
  sessionSeconds++;
  const h = String(Math.floor(sessionSeconds / 3600)).padStart(2, '0');
  const m = String(Math.floor((sessionSeconds % 3600) / 60)).padStart(2, '0');
  const s = String(sessionSeconds % 60).padStart(2, '0');
  const el = document.getElementById('sessionTimer');
  if (el) el.textContent = `${h}:${m}:${s}`;
}, 1000);

// ── Navigation ── 
document.querySelectorAll('.nav-link[data-page]').forEach(link => {
  link.addEventListener('click', e => {
    e.preventDefault();
    const page = link.dataset.page;
    document.querySelectorAll('.nav-link').forEach(l => l.classList.remove('active'));
    link.classList.add('active');
    document.querySelectorAll('.page').forEach(p => p.classList.remove('active'));
    document.getElementById(`page-${page}`).classList.add('active');
  });
});

// ── Mode Toggle ──
function setMode(mode) {
  captureMode = mode;
  document.getElementById('singleTabBtn').classList.toggle('active', mode === 'single');
  document.getElementById('compTabBtn').classList.toggle('active', mode === 'comparison');
  const compRow = document.getElementById('compUrlRow');
  if (mode === 'comparison') {
    compRow.style.opacity = '1';
    compRow.style.pointerEvents = 'auto';
  } else {
    compRow.style.opacity = '0.4';
    compRow.style.pointerEvents = 'none';
  }
}

// ── URL Validation ──
function validateUrl(url) {
  try {
    const u = new URL(url);
    return u.protocol === 'http:' || u.protocol === 'https:';
  } catch { return false; }
}

// ── Log helper ──
function setLog(msg) {
  const ts = new Date().toTimeString().slice(0, 8);
  document.getElementById('logText').textContent = `${ts} ${msg}`;
}

function setStatus(msg, color) {
  const el = document.getElementById('statusVal');
  el.textContent = msg;
  el.style.color = color || 'var(--accent)';
}

// ── Capture countdown ──
function startCountdown(seconds, onDone) {
  const el = document.getElementById('captureCountdown');
  let remaining = seconds;
  const tick = () => {
    const m = String(Math.floor(remaining / 60)).padStart(2, '0');
    const s = String(remaining % 60).padStart(2, '0');
    el.textContent = `00:${m}:${s}`;
    if (remaining <= 0) { onDone(); return; }
    remaining--;
    captureTimer = setTimeout(tick, 1000);
  };
  tick();
}

// ── Start Single Capture ──
async function startCapture() {
  const url = document.getElementById('primaryUrl').value.trim();
  const compUrl = document.getElementById('compUrl').value.trim();

  if (!validateUrl(url)) {
    setLog('ERROR: Invalid URL. Must start with http:// or https://');
    setStatus('Error', 'var(--red)');
    document.getElementById('validationText').textContent = 'Invalid URL format. Please enter a valid http:// or https:// URL.';
    document.getElementById('validationText').style.color = 'var(--red)';
    return;
  }

  if (captureMode === 'comparison') {
    if (!validateUrl(compUrl)) {
      setLog('ERROR: Invalid comparison URL.');
      setStatus('Error', 'var(--red)');
      return;
    }
  }

  // Reset validation text
  document.getElementById('validationText').textContent = "VALIDATION LOGIC: Check target reachability, resolve DNS, verify SSL cert chain, and confirm 'edu' scope permissions.";
  document.getElementById('validationText').style.color = '';

  // Show progress
  document.getElementById('captureProgress').style.display = 'flex';
  document.getElementById('resultsSection').style.display = 'none';
  document.getElementById('startBtn').disabled = true;
  setStatus('Capturing...', 'var(--yellow)');
  setLog('Analysis thread initialized. Buffering capture to temporary disk...');

  startCountdown(10, () => {
    document.getElementById('progressSub').textContent = 'Processing packets...';
  });

  try {
    let endpoint, body;
    if (captureMode === 'comparison') {
      endpoint = `${API_BASE}/api/compare`;
      body = JSON.stringify({ url1: url, url2: compUrl });
    } else {
      endpoint = `${API_BASE}/api/analyze`;
      body = JSON.stringify({ url });
    }

    const resp = await fetch(endpoint, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body
    });
    console.log(resp);
    
    if (!resp.ok) {
      const err = await resp.json().catch(() => ({ error: 'Server error' }));
      throw new Error(err.error || `HTTP ${resp.status}`);
    }

    const data = await resp.json();

    document.getElementById('captureProgress').style.display = 'none';
    document.getElementById('startBtn').disabled = false;
    setStatus('Complete', 'var(--accent)');
    setLog('Capture complete. Fingerprint generated successfully.');

    if (captureMode === 'comparison' && data.fingerprint1 && data.fingerprint2) {
      // Switch to comparison tab and render
      document.querySelectorAll('.nav-link').forEach(l => l.classList.remove('active'));
      document.querySelector('.nav-link[data-page="comparison"]').classList.add('active');
      document.querySelectorAll('.page').forEach(p => p.classList.remove('active'));
      document.getElementById('page-comparison').classList.add('active');
      renderComparison(data.fingerprint1, data.fingerprint2);
    } else {
      renderResults(data);
    }

  } catch (err) {
    document.getElementById('captureProgress').style.display = 'none';
    document.getElementById('startBtn').disabled = false;
    setStatus('Error', 'var(--red)');
    setLog(`ERROR: ${err.message}`);
    if (captureTimer) clearTimeout(captureTimer);
  }
}

// ── Render Analysis Results ──
function renderResults(fp) {
  document.getElementById('resultsSection').style.display = 'block';

  document.getElementById('resultUrl').textContent = fp.site_url || '—';
  document.getElementById('resultTs').textContent = fp.capture_timestamp ? `Captured: ${fp.capture_timestamp}` : '—';
  document.getElementById('classificationBadge').textContent = `CLASSIFICATION: ${fp.behavior_label || 'UNKNOWN'}`;

  document.getElementById('statPackets').textContent = fp.total_packets?.toLocaleString() || '—';
  document.getElementById('statBytes').textContent = formatBytes(fp.total_bytes);
  document.getElementById('statProtocol').textContent = fp.top_protocol || '—';
  document.getElementById('statMeanSize').textContent = fp.mean_packet_size ? `${fp.mean_packet_size} Bytes` : '—';

  // Unique IPs
  const ipList = document.getElementById('uniqueIpList');
  ipList.innerHTML = '';
  if (fp.unique_ips && fp.unique_ips.length) {
    const total = fp.total_packets || 1;
    // Show top 3 + others
    const top = fp.unique_ips.slice(0, 3);
    top.forEach(ip => {
      const pct = ip.pkt_count ? Math.round((ip.pkt_count / total) * 100) : (ip.percent || '—');
      const row = document.createElement('div');
      row.className = 'ip-row';
      row.innerHTML = `<span class="ip-addr">${ip.ip || ip}</span><span class="ip-pct">${pct}%</span>`;
      ipList.appendChild(row);
    });
    if (fp.unique_ips.length > 3) {
      const row = document.createElement('div');
      row.className = 'ip-row';
      row.innerHTML = `<span style="color:var(--text-muted)">Others (${fp.unique_ips.length - 3})</span><span class="ip-pct">—</span>`;
      ipList.appendChild(row);
    }
  }

  // DNS Queries
  const dnsList = document.getElementById('dnsQueryList');
  dnsList.innerHTML = '';
  if (fp.dns_queries && fp.dns_queries.length) {
    fp.dns_queries.slice(0, 5).forEach(q => {
      const d = document.createElement('div');
      d.className = 'dns-item';
      d.innerHTML = `<span class="dns-check">✓</span><span>${typeof q === 'string' ? q : q.name || q.query_string}</span>`;
      dnsList.appendChild(d);
    });
  }

  // ── Charts ──
  destroyChart('protocolChart');
  destroyChart('histogramChart');
  destroyChart('timelineChart');

  renderProtocolChart('protocolChart', fp.protocol_distribution);
  renderHistogramChart('histogramChart', fp.packet_size_buckets || fp.histogram);
  renderTimelineChart('timelineChart', fp.traffic_timeline, null, [fp.site_url]);

  // Click card to open detail view
  document.querySelector('.result-card').style.cursor = 'pointer';
  document.querySelector('.result-card').onclick = () => openDetail(fp);

  // Scroll to results
  document.getElementById('resultsSection').scrollIntoView({ behavior: 'smooth' });
}

// ── Render Comparison Results ──
function renderComparison(fp1, fp2) {
  document.getElementById('compResultsSection').style.display = 'block';

  // Card 1
  document.getElementById('compSite1').textContent = extractDomain(fp1.site_url);
  document.getElementById('compSig1').textContent = `SIG: ${fp1.signature || generateSig(fp1)}`;
  document.getElementById('comp1Packets').textContent = fp1.total_packets?.toLocaleString() || '—';
  document.getElementById('comp1Bytes').textContent = formatBytes(fp1.total_bytes);
  document.getElementById('comp1Ttl').textContent = fp1.avg_ttl ? `${fp1.avg_ttl}ms` : '—';
  document.getElementById('comp1Proto').textContent = fp1.top_protocol || '—';

  // Card 2
  document.getElementById('compSite2').textContent = extractDomain(fp2.site_url);
  document.getElementById('compSig2').textContent = `SIG: ${fp2.signature || generateSig(fp2)}`;
  document.getElementById('comp2Packets').textContent = fp2.total_packets?.toLocaleString() || '—';
  document.getElementById('comp2Bytes').textContent = formatBytes(fp2.total_bytes);
  document.getElementById('comp2Ttl').textContent = fp2.avg_ttl ? `${fp2.avg_ttl}ms` : '—';
  document.getElementById('comp2Proto').textContent = fp2.top_protocol || '—';

  document.getElementById('legendSite1').textContent = extractDomain(fp1.site_url);
  document.getElementById('legendSite2').textContent = extractDomain(fp2.site_url);

  const ref = `${Math.floor(Math.random()*90+10)}-${Math.floor(Math.random()*900+100)}-EE-${Math.floor(Math.random()*90+10)}`;
  document.getElementById('compSessionRef').textContent = ref;

  // Protocol dist boxes
  const p1 = fp1.top_protocol || 'HTTPS';
  const p2 = fp2.top_protocol || 'HTTPS';
  const p1pct = fp1.protocol_distribution ? getTopPercent(fp1.protocol_distribution) : 80;
  const p2pct = fp2.protocol_distribution ? getTopPercent(fp2.protocol_distribution) : 80;
  document.getElementById('protoDists').innerHTML = `
    <div class="proto-dist-item">
      <div class="proto-box cyan">${p1} ${p1pct}%</div>
      <div class="proto-site-label">${extractDomain(fp1.site_url)}</div>
    </div>
    <div class="proto-dist-item">
      <div class="proto-box green">${p2} ${p2pct}%</div>
      <div class="proto-site-label">${extractDomain(fp2.site_url)}</div>
    </div>
  `;

  // Charts
  destroyChart('compTimelineChart');
  destroyChart('compHistChart');

  renderTimelineChart('compTimelineChart', fp1.traffic_timeline, fp2.traffic_timeline, [extractDomain(fp1.site_url), extractDomain(fp2.site_url)]);
  renderCompHistogram('compHistChart', fp1.packet_size_buckets || fp1.histogram, fp2.packet_size_buckets || fp2.histogram, [extractDomain(fp1.site_url), extractDomain(fp2.site_url)]);

  document.getElementById('compResultsSection').scrollIntoView({ behavior: 'smooth' });
}

// ── Start Comparison (from comparison page) ──
async function startComparison() {
  const url1 = document.getElementById('compPrimary').value.trim();
  const url2 = document.getElementById('compSecondary').value.trim();

  if (!validateUrl(url1) || !validateUrl(url2)) {
    alert('Please enter valid URLs starting with http:// or https://');
    return;
  }

  document.getElementById('compareBtn').disabled = true;
  document.getElementById('compareBtn').textContent = 'ANALYZING...';

  try {
    const resp = await fetch(`${API_BASE}/api/compare`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ url1, url2 })
    });

    if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
    const data = await resp.json();
    renderComparison(data.fingerprint1, data.fingerprint2);
  } catch (err) {
    alert(`Comparison failed: ${err.message}`);
  } finally {
    document.getElementById('compareBtn').disabled = false;
    document.getElementById('compareBtn').textContent = 'COMPARE';
  }
}

// ── Open Detail Overlay ──
function openDetail(fp) {
  const ov = document.getElementById('analysisDetailOverlay');
  ov.style.display = 'block';

  document.getElementById('detSite').textContent = fp.site_url || '—';
  document.getElementById('detTls').textContent = fp.tls_version || 'SECURE_TLS_1.3';
  document.getElementById('detBehavior').innerHTML = `▶ ${fp.behavior_label || 'UNKNOWN'}`;
  document.getElementById('detTs').textContent = fp.capture_timestamp || '—';
  document.getElementById('detBytes').textContent = formatBytes(fp.total_bytes);
  document.getElementById('detPackets').textContent = fp.total_packets?.toLocaleString() || '—';
  document.getElementById('detProto').textContent = fp.top_protocol || '—';
  document.getElementById('detMean').textContent = fp.mean_packet_size ? `${fp.mean_packet_size} B` : '—';
  document.getElementById('detMax').textContent = fp.max_packet_size ? `${fp.max_packet_size} B (MTU)` : '—';
  document.getElementById('detHash').textContent = fp.hash || generateHash();
  document.getElementById('detSessionId').textContent = fp.session_id || `${Math.floor(Math.random()*900+100)}-X${Math.floor(Math.random()*90+10)}-L${Math.floor(Math.random()*9+1)}`;
  document.getElementById('detCaptureTime').textContent = fp.capture_duration ? `${fp.capture_duration}s Total` : '10.0s Total';

  // IP Table
  const ipTbody = document.getElementById('detIpTable');
  ipTbody.innerHTML = '';
  const ips = fp.unique_ips || [];
  document.getElementById('detIpCount').textContent = `${ips.length} ACTIVE`;
  ips.slice(0, 5).forEach(ip => {
    const tr = document.createElement('tr');
    tr.innerHTML = `
      <td class="ip-addr">${ip.ip || ip}</td>
      <td>${ip.asn_org || ip.org || '—'}</td>
      <td class="pkt-count">${(ip.pkt_count || 0).toLocaleString()}</td>
    `;
    ipTbody.appendChild(tr);
  });

  // DNS Table
  const dnsTbody = document.getElementById('detDnsTable');
  dnsTbody.innerHTML = '';
  const dns = fp.dns_queries || [];
  dns.slice(0, 6).forEach(q => {
    const name = typeof q === 'string' ? q : q.name || q.query_string || '—';
    const type = typeof q === 'object' ? (q.type || 'A') : 'A';
    const resp = typeof q === 'object' ? (q.response || 'SUCCESS') : 'SUCCESS';
    const tr = document.createElement('tr');
    tr.innerHTML = `
      <td>${name}</td>
      <td>${type}</td>
      <td class="${resp === 'SUCCESS' ? 'success' : 'nxdomain'}">${resp}</td>
    `;
    dnsTbody.appendChild(tr);
  });

  // Detail charts
  destroyChart('detProtoChart');
  destroyChart('detTimelineChart');
  destroyChart('detHistChart');

  renderProtocolChart('detProtoChart', fp.protocol_distribution);
  renderTimelineChart('detTimelineChart', fp.traffic_timeline, null, [fp.site_url]);
  renderDetailHistogram('detHistChart', fp.packet_size_buckets || fp.histogram);

  ov.scrollTop = 0;
}

function closeDetail() {
  document.getElementById('analysisDetailOverlay').style.display = 'none';
}

// ── Chart Helpers ──
function destroyChart(id) {
  if (charts[id]) { charts[id].destroy(); delete charts[id]; }
}

const CHART_COLORS = {
  accent: '#00e5a0',
  cyan: '#4dd9e8',
  yellow: '#ffd166',
  red: '#ff4d6d',
  purple: '#b39ddb',
  orange: '#ffb347',
  grid: 'rgba(30,58,47,0.4)',
  tick: '#3a5a48'
};

Chart.defaults.color = '#3a5a48';
Chart.defaults.borderColor = 'rgba(30,58,47,0.4)';
Chart.defaults.font.family = "'JetBrains Mono', monospace";
Chart.defaults.font.size = 10;

function renderProtocolChart(canvasId, protoDist) {
  const ctx = document.getElementById(canvasId)?.getContext('2d');
  if (!ctx) return;

  let labels, data;
  if (protoDist && typeof protoDist === 'object') {
    labels = Object.keys(protoDist);
    data = Object.values(protoDist);
  } else {
    labels = ['HTTPS', 'TCP', 'UDP', 'DNS', 'Other'];
    data = [70, 15, 8, 5, 2];
  }

  charts[canvasId] = new Chart(ctx, {
    type: 'doughnut',
    data: {
      labels,
      datasets: [{
        data,
        backgroundColor: [CHART_COLORS.accent, CHART_COLORS.cyan, CHART_COLORS.yellow, CHART_COLORS.purple, CHART_COLORS.orange],
        borderColor: '#111b26',
        borderWidth: 2,
        hoverOffset: 6
      }]
    },
    options: {
      responsive: true,
      maintainAspectRatio: true,
      cutout: '60%',
      plugins: {
        legend: {
          position: 'bottom',
          labels: { color: '#5a8070', font: { size: 10 }, padding: 10, boxWidth: 10 }
        },
        tooltip: { callbacks: { label: ctx => ` ${ctx.label}: ${ctx.parsed}%` } }
      }
    }
  });
}

function renderHistogramChart(canvasId, buckets) {
  const ctx = document.getElementById(canvasId)?.getContext('2d');
  if (!ctx) return;

  const labels = ['0-100', '101-500', '501-1000', '1001-1500'];
  let data;
  if (buckets && Array.isArray(buckets)) {
    data = buckets.length === 4 ? buckets : [buckets[0]||0, buckets[1]||0, buckets[2]||0, buckets[3]||0];
  } else if (buckets && typeof buckets === 'object') {
    data = [buckets['0-100']||0, buckets['101-500']||0, buckets['501-1000']||0, buckets['1001-1500']||0];
  } else {
    data = [120, 340, 580, 890];
  }

  charts[canvasId] = new Chart(ctx, {
    type: 'bar',
    data: {
      labels,
      datasets: [{
        label: 'Packets',
        data,
        backgroundColor: CHART_COLORS.cyan,
        borderColor: CHART_COLORS.cyan,
        borderWidth: 0,
        borderRadius: 2
      }]
    },
    options: {
      responsive: true,
      maintainAspectRatio: true,
      plugins: { legend: { display: false } },
      scales: {
        x: { grid: { color: CHART_COLORS.grid }, ticks: { color: CHART_COLORS.tick } },
        y: { grid: { color: CHART_COLORS.grid }, ticks: { color: CHART_COLORS.tick } }
      }
    }
  });
}

function renderDetailHistogram(canvasId, buckets) {
  const ctx = document.getElementById(canvasId)?.getContext('2d');
  if (!ctx) return;

  const labels = ['0-100', '101-500', '501-1000', '1001-1500'];
  let data;
  if (buckets && Array.isArray(buckets)) {
    data = buckets.slice(0, 4);
    while (data.length < 4) data.push(0);
  } else if (buckets && typeof buckets === 'object') {
    data = [buckets['0-100']||0, buckets['101-500']||0, buckets['501-1000']||0, buckets['1001-1500']||0];
  } else {
    data = [80, 210, 620, 1800];
  }

  charts[canvasId] = new Chart(ctx, {
    type: 'bar',
    data: {
      labels,
      datasets: [{
        label: 'Packets',
        data,
        backgroundColor: CHART_COLORS.cyan,
        borderColor: CHART_COLORS.cyan,
        borderWidth: 0,
        borderRadius: 3
      }]
    },
    options: {
      responsive: true,
      maintainAspectRatio: false,
      plugins: { legend: { display: false } },
      scales: {
        x: { grid: { color: CHART_COLORS.grid }, ticks: { color: CHART_COLORS.tick } },
        y: { grid: { color: CHART_COLORS.grid }, ticks: { color: CHART_COLORS.tick } }
      }
    }
  });
  // Ensure canvas has height
  const canvas = document.getElementById(canvasId);
  if (canvas) canvas.style.maxHeight = '200px';
}

function renderTimelineChart(canvasId, timeline1, timeline2, labels) {
  const ctx = document.getElementById(canvasId)?.getContext('2d');
  if (!ctx) return;

  const timeLabels = Array.from({ length: 11 }, (_, i) => `${i}s`);

  let ds1, ds2;
  if (timeline1 && Array.isArray(timeline1)) {
    ds1 = padOrTrim(timeline1, 11);
  } else {
    ds1 = generateFakeTimeline();
  }

  const datasets = [{
    label: labels?.[0] || 'Site 1',
    data: ds1,
    borderColor: CHART_COLORS.cyan,
    backgroundColor: 'rgba(77,217,232,0.08)',
    borderWidth: 1.5,
    pointRadius: 2,
    tension: 0.4,
    fill: true
  }];

  if (timeline2 || labels?.[1]) {
    ds2 = timeline2 && Array.isArray(timeline2) ? padOrTrim(timeline2, 11) : generateFakeTimeline(true);
    datasets.push({
      label: labels?.[1] || 'Site 2',
      data: ds2,
      borderColor: CHART_COLORS.accent,
      backgroundColor: 'rgba(0,229,160,0.06)',
      borderWidth: 1.5,
      pointRadius: 2,
      tension: 0.4,
      fill: true
    });
  }

  charts[canvasId] = new Chart(ctx, {
    type: 'line',
    data: { labels: timeLabels, datasets },
    options: {
      responsive: true,
      maintainAspectRatio: true,
      interaction: { mode: 'index', intersect: false },
      plugins: {
        legend: {
          display: !!labels?.[1],
          labels: { color: '#5a8070', font: { size: 10 }, boxWidth: 20 }
        }
      },
      scales: {
        x: { grid: { color: CHART_COLORS.grid }, ticks: { color: CHART_COLORS.tick } },
        y: {
          grid: { color: CHART_COLORS.grid },
          ticks: { color: CHART_COLORS.tick, callback: v => formatBytes(v, true) }
        }
      }
    }
  });
}

function renderCompHistogram(canvasId, b1, b2, siteLabels) {
  const ctx = document.getElementById(canvasId)?.getContext('2d');
  if (!ctx) return;

  const labels = ['64B', '101-500', '501-1000', '1001-1500B'];
  const d1 = normalizeBuckets(b1, [100, 300, 500, 700]);
  const d2 = normalizeBuckets(b2, [200, 450, 600, 850]);

  charts[canvasId] = new Chart(ctx, {
    type: 'bar',
    data: {
      labels,
      datasets: [
        { label: siteLabels?.[0] || 'Site 1', data: d1, backgroundColor: 'rgba(77,217,232,0.7)', borderRadius: 2 },
        { label: siteLabels?.[1] || 'Site 2', data: d2, backgroundColor: 'rgba(0,229,160,0.7)', borderRadius: 2 }
      ]
    },
    options: {
      responsive: true,
      maintainAspectRatio: true,
      plugins: { legend: { labels: { color: '#5a8070', font: { size: 10 }, boxWidth: 10 } } },
      scales: {
        x: { grid: { color: CHART_COLORS.grid }, ticks: { color: CHART_COLORS.tick } },
        y: { grid: { color: CHART_COLORS.grid }, ticks: { color: CHART_COLORS.tick } }
      }
    }
  });
}

// ── Clear & Export ──
function clearComparison() {
  document.getElementById('compPrimary').value = '';
  document.getElementById('compSecondary').value = '';
  document.getElementById('compResultsSection').style.display = 'none';
  destroyChart('compTimelineChart');
  destroyChart('compHistChart');
}

function exportReport() {
  const url = document.getElementById('resultUrl').textContent;
  alert(`Exporting report for: ${url}\n\nIn production, this downloads a JSON/PDF fingerprint report.`);
}

function exportComparison() {
  alert('Exporting comparison PDF...\n\nIn production, this generates a side-by-side comparison PDF.');
}

function exportPcap() {
  alert('Exporting PCAP file...\n\nIn production, this downloads the raw packet capture file.');
}

// ── Utility ──
function formatBytes(bytes, short = false) {
  if (!bytes && bytes !== 0) return '—';
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  if (bytes < 1024 * 1024 * 1024) return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
  return `${(bytes / (1024 * 1024 * 1024)).toFixed(2)} GB`;
}

function extractDomain(url) {
  try { return new URL(url).hostname; } catch { return url || '—'; }
}

function generateSig(fp) {
  const pfx = (fp.top_protocol || 'UNK').slice(0, 3).toUpperCase();
  return `${pfx}_${Math.floor(Math.random() * 900 + 100)}`;
}

function generateHash() {
  const h = Math.random().toString(16).slice(2, 10);
  const t = Math.random().toString(16).slice(2, 6);
  return `SHA256:${h}...${t}`;
}

function getTopPercent(protoDist) {
  if (!protoDist || typeof protoDist !== 'object') return 80;
  return Math.max(...Object.values(protoDist));
}

function padOrTrim(arr, len) {
  const out = [...arr];
  while (out.length < len) out.push(0);
  return out.slice(0, len);
}

function generateFakeTimeline(higher = false) {
  const base = higher ? 1500 : 800;
  return Array.from({ length: 11 }, () => Math.floor(Math.random() * base + base * 0.2));
}

function normalizeBuckets(b, fallback) {
  if (b && Array.isArray(b)) return padOrTrim(b, 4);
  if (b && typeof b === 'object') return [b['0-100']||0, b['101-500']||0, b['501-1000']||0, b['1001-1500']||0];
  return fallback;
}

// ── Demo Mode: Pre-fill with example data ──
// Called if user wants to see demo without a live backend
function loadDemo() {
  const demoFp = {
    site_url: 'https://security-audit-target.local/analysis',
    capture_timestamp: '2023-10-24 14:22:05 UTC',
    behavior_label: 'STABLE_API_TRAFFIC',
    total_packets: 1248302,
    total_bytes: 883507200,
    top_protocol: 'HTTPS (TLS 1.3)',
    mean_packet_size: 674,
    max_packet_size: 1500,
    tls_version: 'SECURE_TLS_1.3',
    hash: 'SHA256:7f8e...4a12',
    session_id: '884-X99-L2',
    capture_duration: 10.0,
    unique_ips: [
      { ip: '104.18.22.41', asn_org: 'Cloudflare Inc.', pkt_count: 524287, percent: 42 },
      { ip: '172.67.147.202', asn_org: 'Cloudflare Inc.', pkt_count: 349524, percent: 28 },
      { ip: '8.8.8.8', asn_org: 'Google LLC', pkt_count: 82, percent: 0 },
      { ip: '52.41.121.20', asn_org: 'Amazon (AWS)', pkt_count: 4210, percent: 1 }
    ],
    dns_queries: [
      { name: 'api.security-audit.local', type: 'A', response: 'SUCCESS' },
      { name: 'cdn.assets.network.edu', type: 'AAAA', response: 'SUCCESS' },
      { name: 'auth.sso.internal', type: 'CNAME', response: 'SUCCESS' }
    ],
    protocol_distribution: { HTTPS: 72, TCP: 18, UDP: 6, DNS: 3, Other: 1 },
    packet_size_buckets: [210, 480, 890, 1580],
    traffic_timeline: [120, 340, 780, 1200, 950, 1100, 1400, 1050, 880, 640, 220]
  };
  renderResults(demoFp);
  document.getElementById('primaryUrl').value = demoFp.site_url;
  setStatus('Demo', 'var(--cyan)');
  setLog('Demo data loaded. In production, this connects to your Flask backend.');
}

// ── Demo button in log area ──
document.addEventListener('DOMContentLoaded', () => {
  const log = document.getElementById('systemLog');
  const demoBtn = document.createElement('button');
  demoBtn.textContent = '[LOAD DEMO]';
  demoBtn.style.cssText = 'background:none;border:none;color:var(--cyan);cursor:pointer;font-family:var(--font-mono);font-size:11px;margin-left:16px;text-decoration:underline;';
  demoBtn.onclick = loadDemo;
  log.appendChild(demoBtn);
});









// ─────────────────────────────────────────────
// NET_FINGERPRINT_EDU - Frontend Application
// Connects to Flask backend at /api/analyze & /api/compare
// ─────────────────────────────────────────────

// ⚠️ IMPORTANT: Change this to your Flask server's IP if running on different machine
// If Flask and browser are on same machine, keep it as localhost
// const API_BASE = 'http://192.168.1.8:5000/';

// // ── State ──
// let sessionSeconds = 0;
// let captureMode = 'single';
// let charts = {};
// let captureTimer = null;

// // ── Session Timer ──
// setInterval(() => {
//   sessionSeconds++;
//   const h = String(Math.floor(sessionSeconds / 3600)).padStart(2, '0');
//   const m = String(Math.floor((sessionSeconds % 3600) / 60)).padStart(2, '0');
//   const s = String(sessionSeconds % 60).padStart(2, '0');
//   const el = document.getElementById('sessionTimer');
//   if (el) el.textContent = `${h}:${m}:${s}`;
// }, 1000);

// // ── Navigation ── 
// document.querySelectorAll('.nav-link[data-page]').forEach(link => {
//   link.addEventListener('click', e => {
//     e.preventDefault();
//     const page = link.dataset.page;
//     document.querySelectorAll('.nav-link').forEach(l => l.classList.remove('active'));
//     link.classList.add('active');
//     document.querySelectorAll('.page').forEach(p => p.classList.remove('active'));
//     document.getElementById(`page-${page}`).classList.add('active');
//   });
// });

// // ── Mode Toggle ──
// function setMode(mode) {
//   captureMode = mode;
//   document.getElementById('singleTabBtn').classList.toggle('active', mode === 'single');
//   document.getElementById('compTabBtn').classList.toggle('active', mode === 'comparison');
//   const compRow = document.getElementById('compUrlRow');
//   if (mode === 'comparison') {
//     compRow.style.opacity = '1';
//     compRow.style.pointerEvents = 'auto';
//   } else {
//     compRow.style.opacity = '0.4';
//     compRow.style.pointerEvents = 'none';
//   }
// }

// // ── URL Validation ──
// function validateUrl(url) {
//   try {
//     const u = new URL(url);
//     return u.protocol === 'http:' || u.protocol === 'https:';
//   } catch { return false; }
// }

// // ── Log helper ──
// function setLog(msg) {
//   const ts = new Date().toTimeString().slice(0, 8);
//   document.getElementById('logText').textContent = `${ts} ${msg}`;
// }

// function setStatus(msg, color) {
//   const el = document.getElementById('statusVal');
//   el.textContent = msg;
//   el.style.color = color || 'var(--accent)';
// }

// // ── Capture countdown ──
// function startCountdown(seconds, onDone) {
//   const el = document.getElementById('captureCountdown');
//   let remaining = seconds;
//   const tick = () => {
//     const m = String(Math.floor(remaining / 60)).padStart(2, '0');
//     const s = String(remaining % 60).padStart(2, '0');
//     el.textContent = `00:${m}:${s}`;
//     if (remaining <= 0) { onDone(); return; }
//     remaining--;
//     captureTimer = setTimeout(tick, 1000);
//   };
//   tick();
// }

// // ── Start Single Capture ──
// async function startCapture(e) {
//   if (e && e.preventDefault) e.preventDefault();
//   const url = document.getElementById('primaryUrl').value.trim();
//   const compUrl = document.getElementById('compUrl').value.trim();

//   if (!validateUrl(url)) {
//     setLog('ERROR: Invalid URL. Must start with http:// or https://');
//     setStatus('Error', 'var(--red)');
//     document.getElementById('validationText').textContent = 'Invalid URL format. Please enter a valid http:// or https:// URL.';
//     document.getElementById('validationText').style.color = 'var(--red)';
//     return;
//   }

//   if (captureMode === 'comparison') {
//     if (!validateUrl(compUrl)) {
//       setLog('ERROR: Invalid comparison URL.');
//       setStatus('Error', 'var(--red)');
//       return;
//     }
//   }

//   // Reset validation text
//   document.getElementById('validationText').textContent = "VALIDATION LOGIC: Check target reachability, resolve DNS, verify SSL cert chain, and confirm 'edu' scope permissions.";
//   document.getElementById('validationText').style.color = '';

//   // Show progress
//   document.getElementById('captureProgress').style.display = 'flex';
//   document.getElementById('resultsSection').style.display = 'none';
//   document.getElementById('startBtn').disabled = true;
//   setStatus('Capturing...', 'var(--yellow)');
//   setLog('Analysis thread initialized. Buffering capture to temporary disk...');

//   startCountdown(10, () => {
//     document.getElementById('progressSub').textContent = 'Processing packets...';
//   });
//   console.log("Hello World");
  
//   try {
//     let endpoint, body;
//     if (captureMode === 'comparison') {
//       endpoint = `${API_BASE}\\api\\compare`;
//       body = JSON.stringify({ url1: url, url2: compUrl });
//     } else {
//       endpoint = `${API_BASE}\\api\\analyze`;
//       body = JSON.stringify({ url });
//     }

//     const resp = await fetch(endpoint, {
//       method: 'POST',
//       headers: { 'Content-Type': 'application/json' },
//       body
//     });
//     console.log(resp);
    
//     if (!resp.ok) {
//       const err = await resp.json().catch(() => ({ error: 'Server error' }));
//       throw new Error(err.error || `HTTP ${resp.status}`);
//     }

//     const data = await resp.json();

//     document.getElementById('captureProgress').style.display = 'none';
//     document.getElementById('startBtn').disabled = false;
//     setStatus('Complete', 'var(--accent)');
//     setLog('Capture complete. Fingerprint generated successfully.');

//     if (captureMode === 'comparison' && data.fingerprint1 && data.fingerprint2) {
//       // Switch to comparison tab and render
//       document.querySelectorAll('.nav-link').forEach(l => l.classList.remove('active'));
//       document.querySelector('.nav-link[data-page="comparison"]').classList.add('active');
//       document.querySelectorAll('.page').forEach(p => p.classList.remove('active'));
//       document.getElementById('page-comparison').classList.add('active');
//       renderComparison(data.fingerprint1, data.fingerprint2);
//     } else {
//       renderResults(data);
//     }

//   } catch (err) {
//     document.getElementById('captureProgress').style.display = 'none';
//     document.getElementById('startBtn').disabled = false;
//     setStatus('Error', 'var(--red)');
//     setLog(`ERROR: ${err.message}`);
//     if (captureTimer) clearTimeout(captureTimer);
//   }
// }

// // ── Render Analysis Results ──
// function renderResults(fp) {
//   document.getElementById('resultsSection').style.display = 'block';

//   document.getElementById('resultUrl').textContent = fp.site_url || '—';
//   document.getElementById('resultTs').textContent = fp.capture_timestamp ? `Captured: ${fp.capture_timestamp}` : '—';
//   document.getElementById('classificationBadge').textContent = `CLASSIFICATION: ${fp.behavior_label || 'UNKNOWN'}`;

//   document.getElementById('statPackets').textContent = fp.total_packets?.toLocaleString() || '—';
//   document.getElementById('statBytes').textContent = formatBytes(fp.total_bytes);
//   document.getElementById('statProtocol').textContent = fp.top_protocol || '—';
//   document.getElementById('statMeanSize').textContent = fp.mean_packet_size ? `${fp.mean_packet_size} Bytes` : '—';

//   // Unique IPs
//   const ipList = document.getElementById('uniqueIpList');
//   ipList.innerHTML = '';
//   if (fp.unique_ips && fp.unique_ips.length) {
//     const total = fp.total_packets || 1;
//     // Show top 3 + others
//     const top = fp.unique_ips.slice(0, 3);
//     top.forEach(ip => {
//       const pct = ip.pkt_count ? Math.round((ip.pkt_count / total) * 100) : (ip.percent || '—');
//       const row = document.createElement('div');
//       row.className = 'ip-row';
//       row.innerHTML = `<span class="ip-addr">${ip.ip || ip}</span><span class="ip-pct">${pct}%</span>`;
//       ipList.appendChild(row);
//     });
//     if (fp.unique_ips.length > 3) {
//       const row = document.createElement('div');
//       row.className = 'ip-row';
//       row.innerHTML = `<span style="color:var(--text-muted)">Others (${fp.unique_ips.length - 3})</span><span class="ip-pct">—</span>`;
//       ipList.appendChild(row);
//     }
//   }

//   // DNS Queries
//   const dnsList = document.getElementById('dnsQueryList');
//   dnsList.innerHTML = '';
//   if (fp.dns_queries && fp.dns_queries.length) {
//     fp.dns_queries.slice(0, 5).forEach(q => {
//       const d = document.createElement('div');
//       d.className = 'dns-item';
//       d.innerHTML = `<span class="dns-check">✓</span><span>${typeof q === 'string' ? q : q.name || q.query_string}</span>`;
//       dnsList.appendChild(d);
//     });
//   }

//   // ── Charts ──
//   destroyChart('protocolChart');
//   destroyChart('histogramChart');
//   destroyChart('timelineChart');

//   renderProtocolChart('protocolChart', fp.protocol_distribution);
//   renderHistogramChart('histogramChart', fp.packet_size_buckets || fp.histogram);
//   renderTimelineChart('timelineChart', fp.traffic_timeline, null, [fp.site_url]);

//   // Click card to open detail view
//   document.querySelector('.result-card').style.cursor = 'pointer';
//   document.querySelector('.result-card').onclick = () => openDetail(fp);

//   // Scroll to results
//   document.getElementById('resultsSection').scrollIntoView({ behavior: 'smooth' });
// }

// // ── Render Comparison Results ──
// function renderComparison(fp1, fp2) {
//   document.getElementById('compResultsSection').style.display = 'block';

//   // Card 1
//   document.getElementById('compSite1').textContent = extractDomain(fp1.site_url);
//   document.getElementById('compSig1').textContent = `SIG: ${fp1.signature || generateSig(fp1)}`;
//   document.getElementById('comp1Packets').textContent = fp1.total_packets?.toLocaleString() || '—';
//   document.getElementById('comp1Bytes').textContent = formatBytes(fp1.total_bytes);
//   document.getElementById('comp1Ttl').textContent = fp1.avg_ttl ? `${fp1.avg_ttl}ms` : '—';
//   document.getElementById('comp1Proto').textContent = fp1.top_protocol || '—';

//   // Card 2
//   document.getElementById('compSite2').textContent = extractDomain(fp2.site_url);
//   document.getElementById('compSig2').textContent = `SIG: ${fp2.signature || generateSig(fp2)}`;
//   document.getElementById('comp2Packets').textContent = fp2.total_packets?.toLocaleString() || '—';
//   document.getElementById('comp2Bytes').textContent = formatBytes(fp2.total_bytes);
//   document.getElementById('comp2Ttl').textContent = fp2.avg_ttl ? `${fp2.avg_ttl}ms` : '—';
//   document.getElementById('comp2Proto').textContent = fp2.top_protocol || '—';

//   document.getElementById('legendSite1').textContent = extractDomain(fp1.site_url);
//   document.getElementById('legendSite2').textContent = extractDomain(fp2.site_url);

//   const ref = `${Math.floor(Math.random()*90+10)}-${Math.floor(Math.random()*900+100)}-EE-${Math.floor(Math.random()*90+10)}`;
//   document.getElementById('compSessionRef').textContent = ref;

//   // Protocol dist boxes
//   const p1 = fp1.top_protocol || 'HTTPS';
//   const p2 = fp2.top_protocol || 'HTTPS';
//   const p1pct = fp1.protocol_distribution ? getTopPercent(fp1.protocol_distribution) : 80;
//   const p2pct = fp2.protocol_distribution ? getTopPercent(fp2.protocol_distribution) : 80;
//   document.getElementById('protoDists').innerHTML = `
//     <div class="proto-dist-item">
//       <div class="proto-box cyan">${p1} ${p1pct}%</div>
//       <div class="proto-site-label">${extractDomain(fp1.site_url)}</div>
//     </div>
//     <div class="proto-dist-item">
//       <div class="proto-box green">${p2} ${p2pct}%</div>
//       <div class="proto-site-label">${extractDomain(fp2.site_url)}</div>
//     </div>
//   `;

//   // Charts
//   destroyChart('compTimelineChart');
//   destroyChart('compHistChart');

//   renderTimelineChart('compTimelineChart', fp1.traffic_timeline, fp2.traffic_timeline, [extractDomain(fp1.site_url), extractDomain(fp2.site_url)]);
//   renderCompHistogram('compHistChart', fp1.packet_size_buckets || fp1.histogram, fp2.packet_size_buckets || fp2.histogram, [extractDomain(fp1.site_url), extractDomain(fp2.site_url)]);

//   document.getElementById('compResultsSection').scrollIntoView({ behavior: 'smooth' });
// }

// // ── Start Comparison (from comparison page) ──
// async function startComparison() {
//   const url1 = document.getElementById('compPrimary').value.trim();
//   const url2 = document.getElementById('compSecondary').value.trim();

//   if (!validateUrl(url1) || !validateUrl(url2)) {
//     alert('Please enter valid URLs starting with http:// or https://');
//     return;
//   }

//   document.getElementById('compareBtn').disabled = true;
//   document.getElementById('compareBtn').textContent = 'ANALYZING...';

//   try {
//     const resp = await fetch(`${API_BASE}/api/compare`, {
//       method: 'POST',
//       headers: { 'Content-Type': 'application/json' },
//       body: JSON.stringify({ url1, url2 })
//     });

//     if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
//     const data = await resp.json();
//     renderComparison(data.fingerprint1, data.fingerprint2);
//   } catch (err) {
//     alert(`Comparison failed: ${err.message}`);
//   } finally {
//     document.getElementById('compareBtn').disabled = false;
//     document.getElementById('compareBtn').textContent = 'COMPARE';
//   }
// }

// // ── Open Detail Overlay ──
// function openDetail(fp) {
//   const ov = document.getElementById('analysisDetailOverlay');
//   ov.style.display = 'block';

//   document.getElementById('detSite').textContent = fp.site_url || '—';
//   document.getElementById('detTls').textContent = fp.tls_version || 'SECURE_TLS_1.3';
//   document.getElementById('detBehavior').innerHTML = `▶ ${fp.behavior_label || 'UNKNOWN'}`;
//   document.getElementById('detTs').textContent = fp.capture_timestamp || '—';
//   document.getElementById('detBytes').textContent = formatBytes(fp.total_bytes);
//   document.getElementById('detPackets').textContent = fp.total_packets?.toLocaleString() || '—';
//   document.getElementById('detProto').textContent = fp.top_protocol || '—';
//   document.getElementById('detMean').textContent = fp.mean_packet_size ? `${fp.mean_packet_size} B` : '—';
//   document.getElementById('detMax').textContent = fp.max_packet_size ? `${fp.max_packet_size} B (MTU)` : '—';
//   document.getElementById('detHash').textContent = fp.hash || generateHash();
//   document.getElementById('detSessionId').textContent = fp.session_id || `${Math.floor(Math.random()*900+100)}-X${Math.floor(Math.random()*90+10)}-L${Math.floor(Math.random()*9+1)}`;
//   document.getElementById('detCaptureTime').textContent = fp.capture_duration ? `${fp.capture_duration}s Total` : '10.0s Total';

//   // IP Table
//   const ipTbody = document.getElementById('detIpTable');
//   ipTbody.innerHTML = '';
//   const ips = fp.unique_ips || [];
//   document.getElementById('detIpCount').textContent = `${ips.length} ACTIVE`;
//   ips.slice(0, 5).forEach(ip => {
//     const tr = document.createElement('tr');
//     tr.innerHTML = `
//       <td class="ip-addr">${ip.ip || ip}</td>
//       <td>${ip.asn_org || ip.org || '—'}</td>
//       <td class="pkt-count">${(ip.pkt_count || 0).toLocaleString()}</td>
//     `;
//     ipTbody.appendChild(tr);
//   });

//   // DNS Table
//   const dnsTbody = document.getElementById('detDnsTable');
//   dnsTbody.innerHTML = '';
//   const dns = fp.dns_queries || [];
//   dns.slice(0, 6).forEach(q => {
//     const name = typeof q === 'string' ? q : q.name || q.query_string || '—';
//     const type = typeof q === 'object' ? (q.type || 'A') : 'A';
//     const resp = typeof q === 'object' ? (q.response || 'SUCCESS') : 'SUCCESS';
//     const tr = document.createElement('tr');
//     tr.innerHTML = `
//       <td>${name}</td>
//       <td>${type}</td>
//       <td class="${resp === 'SUCCESS' ? 'success' : 'nxdomain'}">${resp}</td>
//     `;
//     dnsTbody.appendChild(tr);
//   });

//   // Detail charts
//   destroyChart('detProtoChart');
//   destroyChart('detTimelineChart');
//   destroyChart('detHistChart');

//   renderProtocolChart('detProtoChart', fp.protocol_distribution);
//   renderTimelineChart('detTimelineChart', fp.traffic_timeline, null, [fp.site_url]);
//   renderDetailHistogram('detHistChart', fp.packet_size_buckets || fp.histogram);

//   ov.scrollTop = 0;
// }

// function closeDetail() {
//   document.getElementById('analysisDetailOverlay').style.display = 'none';
// }

// // ── Chart Helpers ──
// function destroyChart(id) {
//   if (charts[id]) { charts[id].destroy(); delete charts[id]; }
// }

// const CHART_COLORS = {
//   accent: '#00e5a0',
//   cyan: '#4dd9e8',
//   yellow: '#ffd166',
//   red: '#ff4d6d',
//   purple: '#b39ddb',
//   orange: '#ffb347',
//   grid: 'rgba(30,58,47,0.4)',
//   tick: '#3a5a48'
// };

// Chart.defaults.color = '#3a5a48';
// Chart.defaults.borderColor = 'rgba(30,58,47,0.4)';
// Chart.defaults.font.family = "'JetBrains Mono', monospace";
// Chart.defaults.font.size = 10;

// function renderProtocolChart(canvasId, protoDist) {
//   const ctx = document.getElementById(canvasId)?.getContext('2d');
//   if (!ctx) return;

//   let labels, data;
//   if (protoDist && typeof protoDist === 'object') {
//     labels = Object.keys(protoDist);
//     data = Object.values(protoDist);
//   } else {
//     labels = ['HTTPS', 'TCP', 'UDP', 'DNS', 'Other'];
//     data = [70, 15, 8, 5, 2];
//   }

//   charts[canvasId] = new Chart(ctx, {
//     type: 'doughnut',
//     data: {
//       labels,
//       datasets: [{
//         data,
//         backgroundColor: [CHART_COLORS.accent, CHART_COLORS.cyan, CHART_COLORS.yellow, CHART_COLORS.purple, CHART_COLORS.orange],
//         borderColor: '#111b26',
//         borderWidth: 2,
//         hoverOffset: 6
//       }]
//     },
//     options: {
//       responsive: true,
//       maintainAspectRatio: true,
//       cutout: '60%',
//       plugins: {
//         legend: {
//           position: 'bottom',
//           labels: { color: '#5a8070', font: { size: 10 }, padding: 10, boxWidth: 10 }
//         },
//         tooltip: { callbacks: { label: ctx => ` ${ctx.label}: ${ctx.parsed}%` } }
//       }
//     }
//   });
// }

// function renderHistogramChart(canvasId, buckets) {
//   const ctx = document.getElementById(canvasId)?.getContext('2d');
//   if (!ctx) return;

//   const labels = ['0-100', '101-500', '501-1000', '1001-1500'];
//   let data;
//   if (buckets && Array.isArray(buckets)) {
//     data = buckets.length === 4 ? buckets : [buckets[0]||0, buckets[1]||0, buckets[2]||0, buckets[3]||0];
//   } else if (buckets && typeof buckets === 'object') {
//     data = [buckets['0-100']||0, buckets['101-500']||0, buckets['501-1000']||0, buckets['1001-1500']||0];
//   } else {
//     data = [120, 340, 580, 890];
//   }

//   charts[canvasId] = new Chart(ctx, {
//     type: 'bar',
//     data: {
//       labels,
//       datasets: [{
//         label: 'Packets',
//         data,
//         backgroundColor: CHART_COLORS.cyan,
//         borderColor: CHART_COLORS.cyan,
//         borderWidth: 0,
//         borderRadius: 2
//       }]
//     },
//     options: {
//       responsive: true,
//       maintainAspectRatio: true,
//       plugins: { legend: { display: false } },
//       scales: {
//         x: { grid: { color: CHART_COLORS.grid }, ticks: { color: CHART_COLORS.tick } },
//         y: { grid: { color: CHART_COLORS.grid }, ticks: { color: CHART_COLORS.tick } }
//       }
//     }
//   });
// }

// function renderDetailHistogram(canvasId, buckets) {
//   const ctx = document.getElementById(canvasId)?.getContext('2d');
//   if (!ctx) return;

//   const labels = ['0-100', '101-500', '501-1000', '1001-1500'];
//   let data;
//   if (buckets && Array.isArray(buckets)) {
//     data = buckets.slice(0, 4);
//     while (data.length < 4) data.push(0);
//   } else if (buckets && typeof buckets === 'object') {
//     data = [buckets['0-100']||0, buckets['101-500']||0, buckets['501-1000']||0, buckets['1001-1500']||0];
//   } else {
//     data = [80, 210, 620, 1800];
//   }

//   charts[canvasId] = new Chart(ctx, {
//     type: 'bar',
//     data: {
//       labels,
//       datasets: [{
//         label: 'Packets',
//         data,
//         backgroundColor: CHART_COLORS.cyan,
//         borderColor: CHART_COLORS.cyan,
//         borderWidth: 0,
//         borderRadius: 3
//       }]
//     },
//     options: {
//       responsive: true,
//       maintainAspectRatio: false,
//       plugins: { legend: { display: false } },
//       scales: {
//         x: { grid: { color: CHART_COLORS.grid }, ticks: { color: CHART_COLORS.tick } },
//         y: { grid: { color: CHART_COLORS.grid }, ticks: { color: CHART_COLORS.tick } }
//       }
//     }
//   });
//   // Ensure canvas has height
//   const canvas = document.getElementById(canvasId);
//   if (canvas) canvas.style.maxHeight = '200px';
// }

// function renderTimelineChart(canvasId, timeline1, timeline2, labels) {
//   const ctx = document.getElementById(canvasId)?.getContext('2d');
//   if (!ctx) return;

//   const timeLabels = Array.from({ length: 11 }, (_, i) => `${i}s`);

//   let ds1, ds2;
//   if (timeline1 && Array.isArray(timeline1)) {
//     ds1 = padOrTrim(timeline1, 11);
//   } else {
//     ds1 = generateFakeTimeline();
//   }

//   const datasets = [{
//     label: labels?.[0] || 'Site 1',
//     data: ds1,
//     borderColor: CHART_COLORS.cyan,
//     backgroundColor: 'rgba(77,217,232,0.08)',
//     borderWidth: 1.5,
//     pointRadius: 2,
//     tension: 0.4,
//     fill: true
//   }];

//   if (timeline2 || labels?.[1]) {
//     ds2 = timeline2 && Array.isArray(timeline2) ? padOrTrim(timeline2, 11) : generateFakeTimeline(true);
//     datasets.push({
//       label: labels?.[1] || 'Site 2',
//       data: ds2,
//       borderColor: CHART_COLORS.accent,
//       backgroundColor: 'rgba(0,229,160,0.06)',
//       borderWidth: 1.5,
//       pointRadius: 2,
//       tension: 0.4,
//       fill: true
//     });
//   }

//   charts[canvasId] = new Chart(ctx, {
//     type: 'line',
//     data: { labels: timeLabels, datasets },
//     options: {
//       responsive: true,
//       maintainAspectRatio: true,
//       interaction: { mode: 'index', intersect: false },
//       plugins: {
//         legend: {
//           display: !!labels?.[1],
//           labels: { color: '#5a8070', font: { size: 10 }, boxWidth: 20 }
//         }
//       },
//       scales: {
//         x: { grid: { color: CHART_COLORS.grid }, ticks: { color: CHART_COLORS.tick } },
//         y: {
//           grid: { color: CHART_COLORS.grid },
//           ticks: { color: CHART_COLORS.tick, callback: v => formatBytes(v, true) }
//         }
//       }
//     }
//   });
// }

// function renderCompHistogram(canvasId, b1, b2, siteLabels) {
//   const ctx = document.getElementById(canvasId)?.getContext('2d');
//   if (!ctx) return;

//   const labels = ['64B', '101-500', '501-1000', '1001-1500B'];
//   const d1 = normalizeBuckets(b1, [100, 300, 500, 700]);
//   const d2 = normalizeBuckets(b2, [200, 450, 600, 850]);

//   charts[canvasId] = new Chart(ctx, {
//     type: 'bar',
//     data: {
//       labels,
//       datasets: [
//         { label: siteLabels?.[0] || 'Site 1', data: d1, backgroundColor: 'rgba(77,217,232,0.7)', borderRadius: 2 },
//         { label: siteLabels?.[1] || 'Site 2', data: d2, backgroundColor: 'rgba(0,229,160,0.7)', borderRadius: 2 }
//       ]
//     },
//     options: {
//       responsive: true,
//       maintainAspectRatio: true,
//       plugins: { legend: { labels: { color: '#5a8070', font: { size: 10 }, boxWidth: 10 } } },
//       scales: {
//         x: { grid: { color: CHART_COLORS.grid }, ticks: { color: CHART_COLORS.tick } },
//         y: { grid: { color: CHART_COLORS.grid }, ticks: { color: CHART_COLORS.tick } }
//       }
//     }
//   });
// }

// // ── Clear & Export ──
// function clearComparison() {
//   document.getElementById('compPrimary').value = '';
//   document.getElementById('compSecondary').value = '';
//   document.getElementById('compResultsSection').style.display = 'none';
//   destroyChart('compTimelineChart');
//   destroyChart('compHistChart');
// }

// function exportReport() {
//   const url = document.getElementById('resultUrl').textContent;
//   alert(`Exporting report for: ${url}\n\nIn production, this downloads a JSON/PDF fingerprint report.`);
// }

// function exportComparison() {
//   alert('Exporting comparison PDF...\n\nIn production, this generates a side-by-side comparison PDF.');
// }

// function exportPcap() {
//   alert('Exporting PCAP file...\n\nIn production, this downloads the raw packet capture file.');
// }

// // ── Utility ──
// function formatBytes(bytes, short = false) {
//   if (!bytes && bytes !== 0) return '—';
//   if (bytes < 1024) return `${bytes} B`;
//   if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
//   if (bytes < 1024 * 1024 * 1024) return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
//   return `${(bytes / (1024 * 1024 * 1024)).toFixed(2)} GB`;
// }

// function extractDomain(url) {
//   try { return new URL(url).hostname; } catch { return url || '—'; }
// }

// function generateSig(fp) {
//   const pfx = (fp.top_protocol || 'UNK').slice(0, 3).toUpperCase();
//   return `${pfx}_${Math.floor(Math.random() * 900 + 100)}`;
// }

// function generateHash() {
//   const h = Math.random().toString(16).slice(2, 10);
//   const t = Math.random().toString(16).slice(2, 6);
//   return `SHA256:${h}...${t}`;
// }

// function getTopPercent(protoDist) {
//   if (!protoDist || typeof protoDist !== 'object') return 80;
//   return Math.max(...Object.values(protoDist));
// }

// function padOrTrim(arr, len) {
//   const out = [...arr];
//   while (out.length < len) out.push(0);
//   return out.slice(0, len);
// }

// function generateFakeTimeline(higher = false) {
//   const base = higher ? 1500 : 800;
//   return Array.from({ length: 11 }, () => Math.floor(Math.random() * base + base * 0.2));
// }

// function normalizeBuckets(b, fallback) {
//   if (b && Array.isArray(b)) return padOrTrim(b, 4);
//   if (b && typeof b === 'object') return [b['0-100']||0, b['101-500']||0, b['501-1000']||0, b['1001-1500']||0];
//   return fallback;
// }

// // ── Demo Mode: Pre-fill with example data ──
// // Called if user wants to see demo without a live backend
// function loadDemo() {
//   const demoFp = {
//     site_url: 'https://security-audit-target.local/analysis',
//     capture_timestamp: '2023-10-24 14:22:05 UTC',
//     behavior_label: 'STABLE_API_TRAFFIC',
//     total_packets: 1248302,
//     total_bytes: 883507200,
//     top_protocol: 'HTTPS (TLS 1.3)',
//     mean_packet_size: 674,
//     max_packet_size: 1500,
//     tls_version: 'SECURE_TLS_1.3',
//     hash: 'SHA256:7f8e...4a12',
//     session_id: '884-X99-L2',
//     capture_duration: 10.0,
//     unique_ips: [
//       { ip: '104.18.22.41', asn_org: 'Cloudflare Inc.', pkt_count: 524287, percent: 42 },
//       { ip: '172.67.147.202', asn_org: 'Cloudflare Inc.', pkt_count: 349524, percent: 28 },
//       { ip: '8.8.8.8', asn_org: 'Google LLC', pkt_count: 82, percent: 0 },
//       { ip: '52.41.121.20', asn_org: 'Amazon (AWS)', pkt_count: 4210, percent: 1 }
//     ],
//     dns_queries: [
//       { name: 'api.security-audit.local', type: 'A', response: 'SUCCESS' },
//       { name: 'cdn.assets.network.edu', type: 'AAAA', response: 'SUCCESS' },
//       { name: 'auth.sso.internal', type: 'CNAME', response: 'SUCCESS' }
//     ],
//     protocol_distribution: { HTTPS: 72, TCP: 18, UDP: 6, DNS: 3, Other: 1 },
//     packet_size_buckets: [210, 480, 890, 1580],
//     traffic_timeline: [120, 340, 780, 1200, 950, 1100, 1400, 1050, 880, 640, 220]
//   };
//   renderResults(demoFp);
//   document.getElementById('primaryUrl').value = demoFp.site_url;
//   setStatus('Demo', 'var(--cyan)');
//   setLog('Demo data loaded. In production, this connects to your Flask backend.');
// }

// // ── Demo button in log area ──
// document.addEventListener('DOMContentLoaded', () => {
//   const log = document.getElementById('systemLog');
//   const demoBtn = document.createElement('button');
//   demoBtn.textContent = '[LOAD DEMO]';
//   demoBtn.style.cssText = 'background:none;border:none;color:var(--cyan);cursor:pointer;font-family:var(--font-mono);font-size:11px;margin-left:16px;text-decoration:underline;';
//   demoBtn.onclick = loadDemo;
//   log.appendChild(demoBtn);

//   // FIX: Enter key on URL inputs triggers capture instead of page reload
//   ['primaryUrl', 'compUrl'].forEach(id => {
//     const el = document.getElementById(id);
//     if (el) el.addEventListener('keydown', e => {
//       if (e.key === 'Enter') { e.preventDefault(); startCapture(); }
//     });
//   });

//   // FIX: Enter key on comparison page inputs
//   ['compPrimary', 'compSecondary'].forEach(id => {
//     const el = document.getElementById(id);
//     if (el) el.addEventListener('keydown', e => {
//       if (e.key === 'Enter') { e.preventDefault(); startComparison(); }
//     });
//   });
// });