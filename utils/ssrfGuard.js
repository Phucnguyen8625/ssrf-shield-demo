const dns = require('node:dns');
const net = require('node:net');
const http = require('node:http');
const https = require('node:https');
const axios = require('axios');

const MAX_URL_LENGTH = 2048;
const ALLOWED_PROTOCOLS = new Set(['http:', 'https:']);
const BLOCKED_HOSTNAMES = new Set([
  'localhost',
  'localhost.localdomain',
  'ip6-localhost',
  'ip6-loopback',
  'metadata.google.internal',
  'metadata'
]);

const IPV4_BLOCKED_CIDRS = [
  { base: '0.0.0.0', prefix: 8, label: 'Current Network (0.0.0.0/8)' },
  { base: '10.0.0.0', prefix: 8, label: 'Private Network Class A (10.0.0.0/8)' },
  { base: '100.64.0.0', prefix: 10, label: 'Carrier-Grade NAT (100.64.0.0/10)' },
  { base: '127.0.0.0', prefix: 8, label: 'Loopback (127.0.0.0/8)' },
  { base: '169.254.0.0', prefix: 16, label: 'Link-Local / Cloud Metadata (169.254.0.0/16)' },
  { base: '172.16.0.0', prefix: 12, label: 'Private Network Class B (172.16.0.0/12)' },
  { base: '192.0.0.0', prefix: 24, label: 'IETF Protocol Assignments (192.0.0.0/24)' },
  { base: '192.0.2.0', prefix: 24, label: 'TEST-NET-1 (192.0.2.0/24)' },
  { base: '192.168.0.0', prefix: 16, label: 'Private Network Class C (192.168.0.0/16)' },
  { base: '198.18.0.0', prefix: 15, label: 'Benchmarking (198.18.0.0/15)' },
  { base: '198.51.100.0', prefix: 24, label: 'TEST-NET-2 (198.51.100.0/24)' },
  { base: '203.0.113.0', prefix: 24, label: 'TEST-NET-3 (203.0.113.0/24)' },
  { base: '224.0.0.0', prefix: 4, label: 'Multicast (224.0.0.0/4)' },
  { base: '240.0.0.0', prefix: 4, label: 'Reserved / Broadcast (240.0.0.0/4)' }
];

function ipv4ToUint32(ip) {
  const parts = ip.split('.').map(Number);
  if (parts.length !== 4 || parts.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) {
    return null;
  }
  return ((parts[0] << 24) >>> 0) + (parts[1] << 16) + (parts[2] << 8) + parts[3];
}

function isIpv4InCidr(ip, base, prefix) {
  const ipNum = ipv4ToUint32(ip);
  const baseNum = ipv4ToUint32(base);
  if (ipNum === null || baseNum === null) return false;
  const mask = prefix === 0 ? 0 : (0xffffffff << (32 - prefix)) >>> 0;
  return (ipNum & mask) === (baseNum & mask);
}

/**
 * Inspect whether an IPv4 or IPv6 address belongs to a loopback, private, link-local, or reserved range.
 * Returns null if safe/public, or a descriptive reason string if blocked.
 */
function checkRestrictedIp(rawIp) {
  const ip = rawIp.split('%')[0].toLowerCase();
  const ipVersion = net.isIP(ip);

  if (ipVersion === 4) {
    for (const range of IPV4_BLOCKED_CIDRS) {
      if (isIpv4InCidr(ip, range.base, range.prefix)) {
        return `Không được phép truy cập địa chỉ IP nội bộ/đặc biệt (${ip} thuộc dải ${range.label})`;
      }
    }
    return null;
  }

  if (ipVersion === 6) {
    if (ip === '::' || ip === '0:0:0:0:0:0:0:0') {
      return `Không được phép truy cập địa chỉ IPv6 chưa xác định (${ip})`;
    }
    if (ip === '::1' || ip === '0:0:0:0:0:0:0:1') {
      return `Không được phép truy cập địa chỉ IPv6 Loopback (${ip})`;
    }

    // Handle IPv4-mapped IPv6 addresses like ::ffff:127.0.0.1 or ::ffff:7f00:1
    if (ip.startsWith('::ffff:')) {
      const mapped = ip.slice('::ffff:'.length);
      if (net.isIPv4(mapped)) {
        return checkRestrictedIp(mapped);
      }
      const hexGroups = mapped.split(':');
      if (hexGroups.length === 2) {
        const hi = parseInt(hexGroups[0], 16);
        const lo = parseInt(hexGroups[1], 16);
        if (!Number.isNaN(hi) && !Number.isNaN(lo)) {
          const ipv4 = `${(hi >> 8) & 0xff}.${hi & 0xff}.${(lo >> 8) & 0xff}.${lo & 0xff}`;
          return checkRestrictedIp(ipv4);
        }
      }
    }

    const firstHextet = parseInt(ip.split(':')[0] || '0', 16);
    if (!Number.isNaN(firstHextet)) {
      // fc00::/7 Unique Local Address
      if ((firstHextet & 0xfe00) === 0xfc00) {
        return `Không được phép truy cập IPv6 Unique Local (${ip} thuộc fc00::/7)`;
      }
      // fe80::/10 Link-Local
      if ((firstHextet & 0xffc0) === 0xfe80) {
        return `Không được phép truy cập IPv6 Link-Local (${ip} thuộc fe80::/10)`;
      }
      // ff00::/8 Multicast
      if ((firstHextet & 0xff00) === 0xff00) {
        return `Không được phép truy cập IPv6 Multicast (${ip} thuộc ff00::/8)`;
      }
    }

    return null;
  }

  return `Địa chỉ IP không hợp lệ: ${rawIp}`;
}

/**
 * Multi-layer SSRF validation:
 * 1. Input syntax & length validation
 * 2. Protocol whitelisting (HTTP/HTTPS only)
 * 3. Hostname & IP literal checks
 * 4. Active DNS resolution + CIDR blocklist verification
 */
async function checkUrlSafe(rawUrl) {
  if (typeof rawUrl !== 'string' || !rawUrl.trim()) {
    return { safe: false, reason: 'URL đầu vào không được để trống' };
  }

  const trimmed = rawUrl.trim();
  if (trimmed.length > MAX_URL_LENGTH) {
    return { safe: false, reason: `URL vượt quá độ dài tối đa (${MAX_URL_LENGTH} ký tự)` };
  }

  if (/[\x00-\x1f\x7f]/.test(trimmed)) {
    return { safe: false, reason: 'URL chứa ký tự điều khiển không hợp lệ' };
  }

  let parsed;
  try {
    parsed = new URL(trimmed);
  } catch {
    return { safe: false, reason: 'Định dạng URL không hợp lệ' };
  }

  if (!ALLOWED_PROTOCOLS.has(parsed.protocol)) {
    return {
      safe: false,
      reason: `Giao thức "${parsed.protocol}" không được phép. Chỉ chấp nhận HTTP hoặc HTTPS`
    };
  }

  if (parsed.username || parsed.password) {
    return {
      safe: false,
      reason: 'Không cho phép truyền thông tin xác thực (userinfo@) trong URL'
    };
  }

  const hostname = parsed.hostname.replace(/^\[|\]$/g, '').replace(/\.+$/, '').toLowerCase();
  if (!hostname) {
    return { safe: false, reason: 'URL thiếu tên miền hoặc địa chỉ máy chủ đích' };
  }

  if (
    BLOCKED_HOSTNAMES.has(hostname) ||
    hostname.endsWith('.localhost') ||
    hostname.endsWith('.local') ||
    hostname.endsWith('.internal')
  ) {
    return {
      safe: false,
      resolvedIp: hostname === 'localhost' ? '127.0.0.1' : null,
      reason: `Phát hiện nguy cơ SSRF: Không được phép truy cập tên miền nội bộ "${hostname}"`
    };
  }

  // If hostname is already an IP literal, validate immediately
  if (net.isIP(hostname)) {
    const blockReason = checkRestrictedIp(hostname);
    if (blockReason) {
      return { safe: false, resolvedIp: hostname, reason: `Phát hiện nguy cơ SSRF: ${blockReason}` };
    }
    return {
      safe: true,
      parsedUrl: parsed,
      resolvedAddresses: [{ address: hostname, family: net.isIP(hostname) }],
      resolvedIp: hostname
    };
  }

  // Active DNS resolution for all A/AAAA records
  let records;
  try {
    records = await dns.promises.lookup(hostname, { all: true, verbatim: true });
  } catch (err) {
    return {
      safe: false,
      reason: `Không thể phân giải tên miền "${hostname}": ${err.code || err.message}`
    };
  }

  if (!records || records.length === 0) {
    return { safe: false, reason: `Tên miền "${hostname}" không trả về bản ghi IP nào` };
  }

  for (const record of records) {
    const blockReason = checkRestrictedIp(record.address);
    if (blockReason) {
      return {
        safe: false,
        resolvedIp: record.address,
        reason: `Phát hiện nguy cơ SSRF sau phân giải DNS (${hostname} -> ${record.address}): ${blockReason}`
      };
    }
  }

  return {
    safe: true,
    parsedUrl: parsed,
    resolvedAddresses: records,
    resolvedIp: records.map((r) => r.address).join(', ')
  };
}

/**
 * Create a pinned DNS lookup function so the TCP socket connects ONLY to the
 * already-validated IP address(es), mitigating DNS Rebinding attacks.
 */
function createPinnedLookup(resolvedAddresses) {
  return (_hostname, options, callback) => {
    let cb = callback;
    let opts = options;
    if (typeof opts === 'function') {
      cb = opts;
      opts = {};
    }

    if (opts && opts.all) {
      return process.nextTick(() => cb(null, resolvedAddresses));
    }

    const preferred =
      opts && opts.family
        ? resolvedAddresses.find((r) => r.family === opts.family) || resolvedAddresses[0]
        : resolvedAddresses[0];

    return process.nextTick(() => cb(null, preferred.address, preferred.family));
  };
}

/**
 * Execute an HTTP request according to the current security mode.
 */
async function fetchExternalResource(rawUrl, mode) {
  const startedAt = Date.now();

  if (mode === 'VULNERABLE') {
    const response = await axios.get(rawUrl, {
      timeout: 3000,
      maxRedirects: 5,
      responseType: 'arraybuffer',
      validateStatus: () => true
    });

    return {
      response,
      resolvedIp: null,
      durationMs: Date.now() - startedAt
    };
  }

  // SECURE MODE
  const check = await checkUrlSafe(rawUrl);
  if (!check.safe) {
    const error = new Error(check.reason);
    error.code = 'SSRF_BLOCKED';
    error.resolvedIp = check.resolvedIp || null;
    error.durationMs = Date.now() - startedAt;
    throw error;
  }

  const pinnedLookup = createPinnedLookup(check.resolvedAddresses);
  const httpAgent = new http.Agent({ lookup: pinnedLookup });
  const httpsAgent = new https.Agent({ lookup: pinnedLookup });

  const response = await axios.get(check.parsedUrl.href, {
    timeout: 5000,
    maxRedirects: 0, // Prevent Open Redirect SSRF Bypass
    maxContentLength: 5 * 1024 * 1024,
    maxBodyLength: 5 * 1024 * 1024,
    responseType: 'arraybuffer',
    httpAgent,
    httpsAgent,
    validateStatus: () => true
  });

  if (response.status >= 300 && response.status < 400) {
    const location = response.headers.location || '(không rõ)';
    const error = new Error(
      `Phát hiện chuyển hướng HTTP ${response.status} tới "${location}" — Đã chặn để phòng chống Open Redirect SSRF Bypass`
    );
    error.code = 'SSRF_REDIRECT_BLOCKED';
    error.resolvedIp = check.resolvedIp;
    error.httpStatus = response.status;
    error.durationMs = Date.now() - startedAt;
    throw error;
  }

  return {
    response,
    resolvedIp: check.resolvedIp,
    durationMs: Date.now() - startedAt
  };
}

module.exports = {
  checkRestrictedIp,
  checkUrlSafe,
  fetchExternalResource
};
