const path = require('path');
const express = require('express');
const {
  initDatabase,
  listDossiers,
  createDossier,
  approveDossier,
  rejectDossier,
  addAuditLog,
  listAuditLogs,
  clearAuditLogs
} = require('./db');
const { fetchExternalResource } = require('./utils/ssrfGuard');
const { startInternalServer } = require('./internal-server');

const app = express();
const PORT = Number(process.env.PORT) || 3000;

let securityMode = process.env.INITIAL_MODE === 'VULNERABLE' ? 'VULNERABLE' : 'SECURE';

app.use(express.json({ limit: '1mb' }));

// Allow optional cross-origin requests (e.g., if an HTTPS frontend on InfinityFree calls this API)
app.use((req, res, next) => {
  res.setHeader('Access-Control-Allow-Origin', '*');
  res.setHeader('Access-Control-Allow-Methods', 'GET, POST, DELETE, OPTIONS');
  res.setHeader('Access-Control-Allow-Headers', 'Content-Type');
  if (req.method === 'OPTIONS') {
    return res.sendStatus(204);
  }
  return next();
});

app.use(express.static(path.join(__dirname, 'public')));

/**
 * Middleware: validate URL payload presence and basic shape (Input Validation).
 */
function requireUrlField(fieldName) {
  return (req, res, next) => {
    const value = req.body && req.body[fieldName];
    if (typeof value !== 'string' || !value.trim()) {
      return res.status(400).json({
        status: 'ERROR',
        message: `Thiếu tham số bắt buộc "${fieldName}" hoặc dữ liệu không hợp lệ.`
      });
    }
    if (value.trim().length > 2048) {
      return res.status(400).json({
        status: 'ERROR',
        message: 'URL vượt quá độ dài tối đa 2048 ký tự.'
      });
    }
    req.targetUrl = value.trim();
    return next();
  };
}

function parseResponsePayload(response) {
  const contentType = String(response.headers['content-type'] || '').toLowerCase();
  const buffer = Buffer.from(response.data || '');

  if (contentType.startsWith('image/')) {
    const base64 = buffer.toString('base64');
    return {
      kind: 'image',
      contentType,
      sizeBytes: buffer.length,
      dataUri: `data:${contentType.split(';')[0]};base64,${base64}`,
      previewText: `[Image ${contentType}, ${buffer.length} bytes]`
    };
  }

  const text = buffer.toString('utf8');
  try {
    const json = JSON.parse(text);
    return {
      kind: 'json',
      contentType,
      sizeBytes: buffer.length,
      data: json,
      previewText: JSON.stringify(json, null, 2)
    };
  } catch {
    return {
      kind: 'text',
      contentType,
      sizeBytes: buffer.length,
      text: text.slice(0, 4000),
      previewText: text.slice(0, 4000)
    };
  }
}

function detectInternalLeak(targetUrl, parsedPayload) {
  const text = parsedPayload.previewText || '';
  if (
    text.includes('SSRF EXPLOITED') ||
    text.includes('FLAG{') ||
    text.includes('admin_csgt_root') ||
    /(127\.0\.0\.1|localhost):9000/i.test(targetUrl)
  ) {
    return true;
  }
  return false;
}

/**
 * Shared handler for /api/import-image, /api/check-fee, and /api/check-url.
 */
async function handleUrlFetch(endpoint, targetUrl, res) {
  const startedAt = Date.now();
  const mode = securityMode;

  try {
    const { response, resolvedIp, durationMs } = await fetchExternalResource(targetUrl, mode);
    const parsed = parseResponsePayload(response);
    const exploited = mode === 'VULNERABLE' && detectInternalLeak(targetUrl, parsed);
    const logStatus = exploited ? 'EXPLOITED' : 'ALLOWED';

    addAuditLog({
      endpoint,
      input_url: targetUrl,
      mode,
      resolved_ip: resolvedIp,
      status: logStatus,
      reason: exploited
        ? 'CẢNH BÁO: Khai thác SSRF thành công vào dịch vụ nội bộ!'
        : 'Yêu cầu hợp lệ và đã thực thi thành công',
      http_status: response.status,
      response_time_ms: durationMs
    });

    return res.status(200).json({
      status: exploited ? 'SSRF EXPLOITED' : 'ALLOWED',
      mode,
      httpStatus: response.status,
      resolvedIp,
      durationMs,
      ...parsed
    });
  } catch (err) {
    const durationMs = err.durationMs ?? Date.now() - startedAt;
    const isBlocked = err.code === 'SSRF_BLOCKED' || err.code === 'SSRF_REDIRECT_BLOCKED';
    const logStatus = isBlocked ? 'BLOCKED' : 'ERROR';
    const httpCode = isBlocked ? 403 : 502;
    const message = isBlocked
      ? err.message
      : `Không thể kết nối tới địa chỉ đích (${err.code || err.message})`;

    addAuditLog({
      endpoint,
      input_url: targetUrl,
      mode,
      resolved_ip: err.resolvedIp || null,
      status: logStatus,
      reason: message,
      http_status: err.httpStatus || httpCode,
      response_time_ms: durationMs
    });

    return res.status(httpCode).json({
      status: logStatus,
      mode,
      resolvedIp: err.resolvedIp || null,
      durationMs,
      message
    });
  }
}

app.get('/api/health', (_req, res) => {
  res.json({ status: 'OK', mode: securityMode });
});

app.get('/api/mode', (_req, res) => {
  res.json({ mode: securityMode });
});

app.post('/api/mode', (req, res) => {
  const nextMode = req.body && req.body.mode;
  if (nextMode !== 'SECURE' && nextMode !== 'VULNERABLE') {
    return res.status(400).json({
      status: 'ERROR',
      message: 'Chế độ không hợp lệ. Chỉ chấp nhận "SECURE" hoặc "VULNERABLE".'
    });
  }
  securityMode = nextMode;
  return res.json({ mode: securityMode });
});

// Vector SSRF #1: Import image from URL
app.post('/api/import-image', requireUrlField('url'), (req, res) => {
  return handleUrlFetch('/api/import-image', req.targetUrl, res);
});

// Vector SSRF #2: Check registration fee via partner webhook
app.post('/api/check-fee', requireUrlField('webhookUrl'), (req, res) => {
  return handleUrlFetch('/api/check-fee', req.targetUrl, res);
});

// Direct URL security inspector endpoint
app.post('/api/check-url', requireUrlField('url'), (req, res) => {
  return handleUrlFetch('/api/check-url', req.targetUrl, res);
});

// Vehicle Dossiers CRUD
app.get('/api/dossiers', (_req, res) => {
  res.json({ dossiers: listDossiers() });
});

app.post('/api/dossiers', (req, res) => {
  const { owner_name, vehicle_type, brand, chassis_number, engine_number, image_url, image_preview, fee_status } =
    req.body || {};

  if (!owner_name || !vehicle_type || !brand || !chassis_number || !engine_number) {
    return res.status(400).json({
      status: 'ERROR',
      message: 'Vui lòng nhập đầy đủ thông tin chủ xe, loại xe, nhãn hiệu, số khung và số máy.'
    });
  }

  try {
    const dossier = createDossier({
      owner_name: String(owner_name).trim(),
      vehicle_type: String(vehicle_type).trim(),
      brand: String(brand).trim(),
      chassis_number: String(chassis_number).trim().toUpperCase(),
      engine_number: String(engine_number).trim().toUpperCase(),
      image_url: image_url ? String(image_url).trim() : null,
      image_preview: image_preview ? String(image_preview) : null,
      fee_status: fee_status ? String(fee_status).trim() : 'ĐÃ NỘP'
    });
    return res.status(201).json({ status: 'CREATED', dossier });
  } catch (err) {
    if (String(err.message).includes('UNIQUE')) {
      return res.status(409).json({
        status: 'ERROR',
        message: 'Số khung phương tiện đã tồn tại trong hệ thống.'
      });
    }
    return res.status(500).json({ status: 'ERROR', message: 'Lỗi máy chủ khi lưu hồ sơ.' });
  }
});

app.post('/api/dossiers/:id/approve', (req, res) => {
  const id = Number(req.params.id);
  if (!Number.isInteger(id) || id <= 0) {
    return res.status(400).json({ status: 'ERROR', message: 'ID hồ sơ không hợp lệ.' });
  }
  const updated = approveDossier(id);
  if (!updated) {
    return res.status(404).json({ status: 'ERROR', message: 'Không tìm thấy hồ sơ.' });
  }
  return res.json({ status: 'APPROVED', dossier: updated });
});

app.post('/api/dossiers/:id/reject', (req, res) => {
  const id = Number(req.params.id);
  if (!Number.isInteger(id) || id <= 0) {
    return res.status(400).json({ status: 'ERROR', message: 'ID hồ sơ không hợp lệ.' });
  }
  const updated = rejectDossier(id);
  if (!updated) {
    return res.status(404).json({ status: 'ERROR', message: 'Không tìm thấy hồ sơ.' });
  }
  return res.json({ status: 'REJECTED', dossier: updated });
});

// SQLite URL Audit Logs
app.get('/api/logs', (_req, res) => {
  res.json({ logs: listAuditLogs(100) });
});

app.delete('/api/logs', (_req, res) => {
  clearAuditLogs();
  res.json({ status: 'CLEARED' });
});

async function bootstrap() {
  initDatabase();
  if (process.env.AUTO_START_INTERNAL !== 'false') {
    await startInternalServer();
  }
  const server = app.listen(PORT, () => {
    console.log(`[SSRF-SHIELD] Ứng dụng Web chính đang chạy tại http://localhost:${PORT} (Mode: ${securityMode})`);
  });

  server.on('error', (err) => {
    if (err.code === 'EADDRINUSE') {
      console.error(
        `[SSRF-SHIELD] Cổng ${PORT} đang được sử dụng bởi tiến trình khác. Hãy tắt tiến trình đang chiếm cổng ${PORT} hoặc chạy với cổng khác (VD: $env:PORT=3001; npm start).`
      );
      process.exit(1);
    }
    throw err;
  });
}

if (require.main === module) {
  bootstrap().catch((err) => {
    console.error('[SSRF-SHIELD] Lỗi khởi động:', err);
    process.exit(1);
  });
}

module.exports = { app, bootstrap };
