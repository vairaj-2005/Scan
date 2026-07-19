(() => {
  const targetInput = document.getElementById('targetInput');
  const startBtn = document.getElementById('startBtn');
  const stopBtn = document.getElementById('stopBtn');
  const statusPill = document.getElementById('statusPill');
  const statusDot = document.getElementById('statusDot');
  const statusLabel = document.getElementById('statusLabel');
  const resolvedIp = document.getElementById('resolvedIp');
  const totalCount = document.getElementById('totalCount');
  const rateNow = document.getElementById('rateNow');
  const errorLine = document.getElementById('errorLine');
  const blipGroup = document.getElementById('blipGroup');
  const blockedList = document.getElementById('blockedList');
  const tableBody = document.getElementById('packetTableBody');
  const chartLine = document.getElementById('chartLine');
  const chartArea = document.getElementById('chartArea');
  const chartGrid = document.getElementById('chartGrid');

  let lastId = 0;
  let capturing = false;
  let pollTimer = null;
  let recentTimestamps = []; // for "rate now" display

  const CHART_W = 600;
  const CHART_H = 180;

  function setStatus(isCapturing) {
    capturing = isCapturing;
    statusLabel.textContent = isCapturing ? 'CAPTURING' : 'IDLE';
    statusPill.classList.toggle('live', isCapturing);
    startBtn.disabled = isCapturing;
    stopBtn.disabled = !isCapturing;
    targetInput.disabled = isCapturing;
  }

  function showError(msg) {
    errorLine.textContent = msg || '';
  }

  // ---------- Radar blips ----------
  function hashToAngle(ip) {
    let h = 0;
    for (let i = 0; i < ip.length; i++) {
      h = (h * 31 + ip.charCodeAt(i)) >>> 0;
    }
    return (h % 360) * (Math.PI / 180);
  }

  function hashToRadius(ip) {
    let h = 0;
    for (let i = 0; i < ip.length; i++) {
      h = (h * 17 + ip.charCodeAt(i)) >>> 0;
    }
    return 30 + (h % 100); // 30 - 130 px from center
  }

  function addBlip(ip, blocked) {
    const angle = hashToAngle(ip);
    const radius = hashToRadius(ip);
    const cx = 150 + radius * Math.cos(angle);
    const cy = 150 + radius * Math.sin(angle);

    const circle = document.createElementNS('http://www.w3.org/2000/svg', 'circle');
    circle.setAttribute('cx', cx.toFixed(1));
    circle.setAttribute('cy', cy.toFixed(1));
    circle.setAttribute('r', '5');
    circle.setAttribute('class', 'blip' + (blocked ? ' blocked' : ''));
    blipGroup.appendChild(circle);
    setTimeout(() => circle.remove(), 2700);
  }

  // ---------- Table ----------
  function formatTime(epochSeconds) {
    const d = new Date(epochSeconds * 1000);
    return d.toLocaleTimeString([], { hour12: false }) + '.' + String(d.getMilliseconds()).padStart(3, '0');
  }

  function rowHtml(p) {
    const blockedClass = p.blocked ? ' is-blocked' : '';
    return `
      <tr class="${blockedClass.trim()}" data-src="${p.src}" data-dst="${p.dst}">
        <td>${formatTime(p.time)}</td>
        <td>${p.src}</td>
        <td>${p.dst}</td>
        <td><span class="type-pill">${p.type}</span></td>
        <td class="action-cell">
          <button class="btn-mini block" data-ip="${p.src}" data-action="block">Block src</button>
          <button class="btn-mini allow" data-ip="${p.src}" data-action="allow">Allow src</button>
        </td>
      </tr>`;
  }

  function prependRows(newPackets) {
    if (newPackets.length === 0) return;
    const emptyRow = tableBody.querySelector('.empty-row');
    if (emptyRow) emptyRow.remove();

    const html = newPackets.map(rowHtml).join('');
    tableBody.insertAdjacentHTML('afterbegin', html);

    // cap rendered rows so the DOM doesn't grow unbounded
    const rows = tableBody.querySelectorAll('tr:not(.empty-row)');
    if (rows.length > 300) {
      for (let i = 300; i < rows.length; i++) rows[i].remove();
    }
  }

  tableBody.addEventListener('click', (e) => {
    const btn = e.target.closest('button[data-action]');
    if (!btn) return;
    const ip = btn.dataset.ip;
    const action = btn.dataset.action;
    if (action === 'block') blockIp(ip);
    else allowIp(ip);
  });

  blockedList.addEventListener('click', (e) => {
    const btn = e.target.closest('button[data-action="allow"]');
    if (!btn) return;
    allowIp(btn.dataset.ip);
  });

  // ---------- Chart ----------
  function drawGridOnce() {
    chartGrid.innerHTML = '';
    for (let i = 0; i <= 4; i++) {
      const y = (CHART_H / 4) * i;
      const line = document.createElementNS('http://www.w3.org/2000/svg', 'line');
      line.setAttribute('x1', 0);
      line.setAttribute('x2', CHART_W);
      line.setAttribute('y1', y);
      line.setAttribute('y2', y);
      line.setAttribute('class', 'chart-grid-line');
      chartGrid.appendChild(line);
    }
  }

  function drawChart(counts) {
    const max = Math.max(1, ...counts);
    const n = counts.length;
    const stepX = CHART_W / (n - 1);

    const points = counts.map((c, i) => {
      const x = i * stepX;
      const y = CHART_H - (c / max) * (CHART_H - 12) - 4;
      return [x, y];
    });

    const linePath = points.map((p, i) => (i === 0 ? `M${p[0]},${p[1]}` : `L${p[0]},${p[1]}`)).join(' ');
    const areaPath = `${linePath} L${CHART_W},${CHART_H} L0,${CHART_H} Z`;

    chartLine.setAttribute('d', linePath);
    chartArea.setAttribute('d', areaPath);
  }

  // ---------- Blocked list ----------
  function renderBlocked(ips) {
    if (ips.length === 0) {
      blockedList.innerHTML = '<li class="empty-row">No blocked addresses yet.</li>';
      return;
    }
    blockedList.innerHTML = ips.map(ip => `
      <li>
        <span><span class="ip">${ip}</span></span>
        <button class="btn-mini allow" data-action="allow" data-ip="${ip}">Allow</button>
      </li>`).join('');
  }

  async function refreshBlocked() {
    try {
      const res = await fetch('/api/blocked');
      const data = await res.json();
      renderBlocked(data.blocked || []);
    } catch (_) { /* ignore transient errors */ }
  }

  // ---------- API calls ----------
  async function startCapture() {
    showError('');
    const target = targetInput.value.trim();
    if (!target) {
      showError('Enter a URL or IP address first.');
      return;
    }
    startBtn.disabled = true;
    try {
      const res = await fetch('/api/start', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ target }),
      });
      const data = await res.json();
      if (!data.ok) {
        showError(data.error || 'Could not start capture.');
        startBtn.disabled = false;
        return;
      }
      resolvedIp.textContent = data.target_ip;
      setStatus(true);
      beginPolling();
    } catch (err) {
      showError('Network error contacting the server.');
      startBtn.disabled = false;
    }
  }

  async function stopCapture() {
    stopBtn.disabled = true;
    try {
      await fetch('/api/stop', { method: 'POST' });
    } catch (_) { /* ignore */ }
    setStatus(false);
    stopPolling();
  }

  async function blockIp(ip) {
    try {
      const res = await fetch('/api/block', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ ip }),
      });
      const data = await res.json();
      if (data.ok) {
        document.querySelectorAll(`tr[data-src="${ip}"], tr[data-dst="${ip}"]`)
          .forEach(row => row.classList.add('is-blocked'));
        refreshBlocked();
      }
    } catch (_) { /* ignore */ }
  }

  async function allowIp(ip) {
    try {
      const res = await fetch('/api/allow', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ ip }),
      });
      const data = await res.json();
      if (data.ok) {
        document.querySelectorAll(`tr[data-src="${ip}"], tr[data-dst="${ip}"]`)
          .forEach(row => row.classList.remove('is-blocked'));
        refreshBlocked();
      }
    } catch (_) { /* ignore */ }
  }

  // ---------- Polling loop ----------
  async function pollPackets() {
    try {
      const res = await fetch(`/api/packets?since=${lastId}`);
      const data = await res.json();

      if (data.packets && data.packets.length) {
        prependRows(data.packets);
        const now = Date.now() / 1000;
        data.packets.forEach(p => {
          lastId = Math.max(lastId, p.id);
          addBlip(p.src, p.blocked);
          recentTimestamps.push(now);
        });
      }

      recentTimestamps = recentTimestamps.filter(t => Date.now() / 1000 - t < 5);
      rateNow.textContent = `${(recentTimestamps.length / 5).toFixed(1)} / s`;

      const statsRes = await fetch('/api/stats');
      const stats = await statsRes.json();
      drawChart(stats.counts);

      const statusRes = await fetch('/api/status');
      const status = await statusRes.json();
      totalCount.textContent = status.total_packets;

      if (!status.capturing && capturing) {
        // server-side capture stopped unexpectedly
        setStatus(false);
        stopPolling();
      }
    } catch (_) {
      // transient network hiccup — keep trying on next tick
    }
  }

  function beginPolling() {
    if (pollTimer) return;
    pollPackets();
    pollTimer = setInterval(pollPackets, 1000);
  }

  function stopPolling() {
    if (pollTimer) {
      clearInterval(pollTimer);
      pollTimer = null;
    }
  }

  // ---------- Init ----------
  startBtn.addEventListener('click', startCapture);
  stopBtn.addEventListener('click', stopCapture);
  targetInput.addEventListener('keydown', (e) => {
    if (e.key === 'Enter' && !startBtn.disabled) startCapture();
  });

  drawGridOnce();
  drawChart(new Array(60).fill(0));
  setStatus(false);
  refreshBlocked();

  // Pick up an already-running server-side capture (e.g. page refresh)
  (async () => {
    try {
      const res = await fetch('/api/status');
      const data = await res.json();
      if (data.capturing) {
        targetInput.value = data.target_input || '';
        resolvedIp.textContent = data.target_ip || '—';
        setStatus(true);
        beginPolling();
      }
    } catch (_) { /* ignore */ }
  })();
})();
