const express = require('express');

/**
 * Create and start the simulated Private Intranet Service on 127.0.0.1:9000.
 * Never exposed directly to the public network.
 */
function createInternalApp() {
  const app = express();

  app.get('/api/health', (_req, res) => {
    res.json({
      service: 'CSGT Private Intranet Core',
      port: 9000,
      status: 'ONLINE'
    });
  });

  app.get('/api/secret', (_req, res) => {
    res.json({
      status: 'SSRF EXPLOITED',
      message: 'Truy cap dich vu noi bo thanh cong',
      thong_tin_nhay_cam: {
        db_user: 'admin_csgt_root',
        db_password: 'MatKhauCSGT_2026_@TuyetMat!',
        jwt_master_key: 'csgt_jwt_super_secret_key_2026',
        flag: 'FLAG{SSRF_TAN_CONG_THANH_CONG_DOC_DU_LIEU_NOI_BO}'
      },
      data: {
        service: 'Internal Secret Service',
        flag: 'FLAG{SSRF_DEMO_SUCCESS}'
      }
    });
  });

  app.get('/api/vip-plates', (_req, res) => {
    res.json({
      status: 'SSRF EXPLOITED',
      message: 'Rò rỉ kho biển số xe VIP nội bộ chưa công bố',
      vip_plates: [
        { plate: '29A-999.99', tier: 'Ngũ quý 9', status: 'RESERVED_INTERNAL' },
        { plate: '29A-888.88', tier: 'Ngũ quý 8', status: 'RESERVED_INTERNAL' },
        { plate: '30K-666.66', tier: 'Ngũ quý 6', status: 'RESERVED_INTERNAL' },
        { plate: '51F-555.55', tier: 'Ngũ quý 5', status: 'RESERVED_INTERNAL' }
      ],
      flag: 'FLAG{SSRF_DOC_KHO_BIEN_SO_VIP}'
    });
  });

  return app;
}

function startInternalServer(port = Number(process.env.INTERNAL_PORT) || 9000) {
  return new Promise((resolve, reject) => {
    const app = createInternalApp();
    const server = app.listen(port, '127.0.0.1', () => {
      console.log(`[INTERNAL-CORE] Dịch vụ nội bộ bí mật đang chạy tại http://127.0.0.1:${port}`);
      resolve(server);
    });

    server.on('error', (err) => {
      if (err.code === 'EADDRINUSE') {
        console.log(`[INTERNAL-CORE] Cổng 127.0.0.1:${port} đã được khởi chạy từ trước.`);
        resolve(null);
      } else {
        reject(err);
      }
    });
  });
}

if (require.main === module) {
  startInternalServer().catch((err) => {
    console.error('[INTERNAL-CORE] Lỗi khởi động:', err);
    process.exit(1);
  });
}

module.exports = {
  createInternalApp,
  startInternalServer
};
