const API_BASE = (window.SSRF_API_BASE || '').replace(/\/$/, '');

let currentMode = 'SECURE';
let latestImagePreview = null;

const modeToggleBtn = document.getElementById('modeToggleBtn');
const modeIndicator = document.getElementById('modeIndicator');
const modeBanner = document.getElementById('modeBanner');
const modeBannerTitle = document.getElementById('modeBannerTitle');
const modeBannerDesc = document.getElementById('modeBannerDesc');

const imageUrlInput = document.getElementById('imageUrlInput');
const webhookUrlInput = document.getElementById('webhookUrlInput');
const imagePreviewWrapper = document.getElementById('imagePreviewWrapper');
const imagePreview = document.getElementById('imagePreview');

const liveResponseCard = document.getElementById('liveResponseCard');
const liveStatusBadge = document.getElementById('liveStatusBadge');
const liveMetaInfo = document.getElementById('liveMetaInfo');
const liveResponsePre = document.getElementById('liveResponsePre');

function apiUrl(path) {
  return `${API_BASE}${path}`;
}

function escapeHtml(text) {
  const div = document.createElement('div');
  div.textContent = text == null ? '' : String(text);
  return div.innerHTML;
}

function updateModeUI(mode) {
  currentMode = mode;
  if (mode === 'VULNERABLE') {
    modeToggleBtn.className = 'btn btn-danger fw-semibold px-3 py-2 d-flex align-items-center gap-2';
    modeIndicator.textContent = '🔴 Đang ở: VULNERABLE MODE (Chưa vá lỗi)';
    modeBanner.className =
      'alert alert-danger d-flex align-items-center justify-content-between flex-wrap gap-2 shadow-sm mb-4';
    modeBannerTitle.innerHTML =
      '<i class="bi bi-exclamation-triangle-fill me-1"></i> Chế độ Có lỗ hổng (VULNERABLE MODE):';
    modeBannerDesc.textContent =
      'Máy chủ gửi thẳng yêu cầu HTTP không qua bộ lọc checkUrlSafe — có thể bị khai thác SSRF vào 127.0.0.1:9000!';
  } else {
    modeToggleBtn.className = 'btn btn-success fw-semibold px-3 py-2 d-flex align-items-center gap-2';
    modeIndicator.textContent = '🟢 Đang ở: SECURE MODE (Đã vá lỗi)';
    modeBanner.className =
      'alert alert-success d-flex align-items-center justify-content-between flex-wrap gap-2 shadow-sm mb-4';
    modeBannerTitle.innerHTML =
      '<i class="bi bi-shield-check me-1"></i> Chế độ Bảo mật (SECURE MODE):';
    modeBannerDesc.textContent =
      'Kích hoạt phòng thủ nhiều lớp: kiểm tra giao thức HTTP/HTTPS, phân giải DNS, chặn IP nội bộ (CIDR), chống DNS Rebinding và tắt HTTP Redirect.';
  }
}

async function fetchMode() {
  const res = await fetch(apiUrl('/api/mode'));
  const data = await res.json();
  updateModeUI(data.mode);
}

modeToggleBtn.addEventListener('click', async () => {
  const nextMode = currentMode === 'SECURE' ? 'VULNERABLE' : 'SECURE';
  const res = await fetch(apiUrl('/api/mode'), {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ mode: nextMode })
  });
  const data = await res.json();
  updateModeUI(data.mode);
});

function renderLiveResponse(endpoint, httpStatus, payload) {
  liveResponseCard.classList.remove('state-exploited', 'state-blocked', 'state-allowed');

  const status = payload.status || 'UNKNOWN';
  if (status === 'SSRF EXPLOITED') {
    liveResponseCard.classList.add('state-exploited');
    liveStatusBadge.className = 'badge bg-danger';
    liveStatusBadge.textContent = '⚠️ SSRF EXPLOITED (Rò rỉ dữ liệu!)';
  } else if (status === 'BLOCKED') {
    liveResponseCard.className = 'state-blocked';
    liveStatusBadge.className = 'badge bg-success';
    liveStatusBadge.textContent = '🛡️ BLOCKED (Đã chặn SSRF)';
  } else if (status === 'ALLOWED') {
    liveResponseCard.classList.add('state-allowed');
    liveStatusBadge.className = 'badge bg-primary';
    liveStatusBadge.textContent = '✅ ALLOWED (Hợp lệ)';
  } else {
    liveStatusBadge.className = 'badge bg-warning text-dark';
    liveStatusBadge.textContent = `HTTP ${httpStatus}`;
  }

  liveMetaInfo.textContent = `Endpoint: ${endpoint} | Mode: ${payload.mode || currentMode} | IP: ${
    payload.resolvedIp || 'N/A'
  } | Latency: ${payload.durationMs ?? '-'} ms`;

  const displayPayload = { ...payload };
  if (displayPayload.dataUri && displayPayload.dataUri.length > 120) {
    displayPayload.dataUri = `${displayPayload.dataUri.slice(0, 80)}... [base64 image truncated]`;
  }
  liveResponsePre.textContent = JSON.stringify(displayPayload, null, 2);
}

async function callImportImage(url) {
  imagePreviewWrapper.classList.add('d-none');
  latestImagePreview = null;

  const res = await fetch(apiUrl('/api/import-image'), {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ url })
  });
  const data = await res.json();
  renderLiveResponse('/api/import-image', res.status, data);

  if (data.kind === 'image' && data.dataUri) {
    latestImagePreview = data.dataUri;
    imagePreview.src = data.dataUri;
    imagePreviewWrapper.classList.remove('d-none');
  }
  loadLogs();
}

async function callCheckFee(webhookUrl) {
  const res = await fetch(apiUrl('/api/check-fee'), {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ webhookUrl })
  });
  const data = await res.json();
  renderLiveResponse('/api/check-fee', res.status, data);
  loadLogs();
}

document.getElementById('importImageBtn').addEventListener('click', () => {
  callImportImage(imageUrlInput.value.trim());
});

document.getElementById('checkFeeBtn').addEventListener('click', () => {
  callCheckFee(webhookUrlInput.value.trim());
});

document.querySelectorAll('.payload-btn').forEach((btn) => {
  btn.addEventListener('click', () => {
    const target = btn.dataset.target;
    const url = btn.dataset.url;
    if (target === 'webhook') {
      webhookUrlInput.value = url;
      callCheckFee(url);
    } else {
      imageUrlInput.value = url;
      callImportImage(url);
    }
  });
});

document.getElementById('dossierForm').addEventListener('submit', async (e) => {
  e.preventDefault();
  const msgEl = document.getElementById('dossierSubmitMsg');
  msgEl.textContent = 'Đang lưu hồ sơ...';
  msgEl.className = 'small text-secondary';

  const body = {
    owner_name: document.getElementById('ownerName').value,
    vehicle_type: document.getElementById('vehicleType').value,
    brand: document.getElementById('brand').value,
    chassis_number: document.getElementById('chassisNumber').value,
    engine_number: document.getElementById('engineNumber').value,
    image_url: imageUrlInput.value,
    image_preview: latestImagePreview
  };

  const res = await fetch(apiUrl('/api/dossiers'), {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body)
  });
  const data = await res.json();
  if (res.ok) {
    msgEl.textContent = `Đã tiếp nhận hồ sơ #${data.dossier.id}!`;
    msgEl.className = 'small text-success fw-semibold';
    e.target.reset();
    loadDossiers();
  } else {
    msgEl.textContent = data.message || 'Lỗi nộp hồ sơ';
    msgEl.className = 'small text-danger fw-semibold';
  }
});

async function loadDossiers() {
  const res = await fetch(apiUrl('/api/dossiers'));
  const data = await res.json();
  const tbody = document.getElementById('dossiersTableBody');
  tbody.innerHTML = '';

  for (const d of data.dossiers || []) {
    let badgeClass = 'bg-warning text-dark';
    if (d.status === 'ĐÃ DUYỆT') badgeClass = 'bg-success';
    if (d.status === 'TỪ CHỐI') badgeClass = 'bg-danger';

    const tr = document.createElement('tr');
    tr.innerHTML = `
      <td class="fw-bold">#${d.id}</td>
      <td>${escapeHtml(d.owner_name)}</td>
      <td>${escapeHtml(d.vehicle_type)}<br><small class="text-muted">${escapeHtml(d.brand)}</small></td>
      <td class="font-monospace small">${escapeHtml(d.chassis_number)}<br><span class="text-muted">${escapeHtml(d.engine_number)}</span></td>
      <td><span class="badge bg-info text-dark">${escapeHtml(d.fee_status)}</span></td>
      <td><span class="badge ${badgeClass}">${escapeHtml(d.status)}</span></td>
      <td class="fw-bold text-primary">${d.license_plate ? escapeHtml(d.license_plate) : '<span class="text-muted">-</span>'}</td>
      <td class="text-end">
        <div class="btn-group btn-group-sm">
          <button class="btn btn-success approve-btn" data-id="${d.id}" ${d.status === 'ĐÃ DUYỆT' ? 'disabled' : ''}>
            Duyệt &amp; Cấp biển
          </button>
          <button class="btn btn-outline-danger reject-btn" data-id="${d.id}" ${d.status === 'TỪ CHỐI' ? 'disabled' : ''}>
            Từ chối
          </button>
        </div>
      </td>
    `;
    tbody.appendChild(tr);
  }

  tbody.querySelectorAll('.approve-btn').forEach((btn) => {
    btn.addEventListener('click', async () => {
      await fetch(apiUrl(`/api/dossiers/${btn.dataset.id}/approve`), { method: 'POST' });
      loadDossiers();
    });
  });

  tbody.querySelectorAll('.reject-btn').forEach((btn) => {
    btn.addEventListener('click', async () => {
      await fetch(apiUrl(`/api/dossiers/${btn.dataset.id}/reject`), { method: 'POST' });
      loadDossiers();
    });
  });
}

async function loadLogs() {
  const res = await fetch(apiUrl('/api/logs'));
  const data = await res.json();
  const tbody = document.getElementById('logsTableBody');
  tbody.innerHTML = '';

  for (const log of data.logs || []) {
    let badge = 'bg-secondary';
    if (log.status === 'BLOCKED') badge = 'bg-success';
    if (log.status === 'EXPLOITED') badge = 'bg-danger';
    if (log.status === 'ALLOWED') badge = 'bg-primary';
    if (log.status === 'ERROR') badge = 'bg-warning text-dark';

    const tr = document.createElement('tr');
    tr.innerHTML = `
      <td>#${log.id}</td>
      <td class="small text-muted">${escapeHtml(log.created_at)}</td>
      <td class="font-monospace small">${escapeHtml(log.endpoint)}</td>
      <td><span class="badge ${log.mode === 'SECURE' ? 'bg-success-subtle text-success' : 'bg-danger-subtle text-danger'}">${escapeHtml(log.mode)}</span></td>
      <td class="font-monospace small text-break" style="max-width:240px;">${escapeHtml(log.input_url)}</td>
      <td class="font-monospace small">${escapeHtml(log.resolved_ip || '-')}</td>
      <td><span class="badge ${badge}">${escapeHtml(log.status)}</span></td>
      <td class="small">${escapeHtml(log.reason || '')}</td>
      <td class="small font-monospace">${log.http_status ?? '-'} / ${log.response_time_ms ?? '-'}ms</td>
    `;
    tbody.appendChild(tr);
  }
}

document.getElementById('refreshDossiersBtn').addEventListener('click', loadDossiers);
document.getElementById('refreshLogsBtn').addEventListener('click', loadLogs);

document.getElementById('clearLogsBtn').addEventListener('click', async () => {
  await fetch(apiUrl('/api/logs'), { method: 'DELETE' });
  loadLogs();
});

document.getElementById('inspectorRunBtn').addEventListener('click', async () => {
  const url = document.getElementById('inspectorUrlInput').value.trim();
  const box = document.getElementById('inspectorResultBox');
  const pre = document.getElementById('inspectorResultPre');

  const res = await fetch(apiUrl('/api/check-url'), {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ url })
  });
  const data = await res.json();
  box.classList.remove('d-none');
  pre.textContent = JSON.stringify(data, null, 2);
  renderLiveResponse('/api/check-url', res.status, data);
  loadLogs();
});

// Initialize on load
(async function init() {
  try {
    await fetchMode();
    await loadDossiers();
    await loadLogs();
  } catch (err) {
    liveResponsePre.textContent = `Không thể kết nối tới Backend API (${API_BASE || 'same-origin'}): ${err.message}`;
  }
})();
