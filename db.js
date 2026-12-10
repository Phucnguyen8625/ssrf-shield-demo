const path = require('path');
const { DatabaseSync } = require('node:sqlite');

const DB_PATH = path.join(__dirname, 'ssrf_shield.db');
const db = new DatabaseSync(DB_PATH);

/**
 * Initialize SQLite schema and seed sample vehicle dossiers if empty.
 */
function initDatabase() {
  db.exec(`
    PRAGMA journal_mode = WAL;

    CREATE TABLE IF NOT EXISTS dossiers (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      owner_name TEXT NOT NULL,
      vehicle_type TEXT NOT NULL,
      brand TEXT NOT NULL,
      chassis_number TEXT NOT NULL UNIQUE,
      engine_number TEXT NOT NULL,
      image_url TEXT,
      image_preview TEXT,
      fee_status TEXT NOT NULL DEFAULT 'ĐÃ NỘP',
      status TEXT NOT NULL DEFAULT 'CHỜ DUYỆT',
      license_plate TEXT,
      created_at DATETIME DEFAULT CURRENT_TIMESTAMP
    );

    CREATE TABLE IF NOT EXISTS url_audit_logs (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      endpoint TEXT NOT NULL,
      input_url TEXT NOT NULL,
      mode TEXT NOT NULL,
      resolved_ip TEXT,
      status TEXT NOT NULL,
      reason TEXT,
      http_status INTEGER,
      response_time_ms INTEGER,
      created_at DATETIME DEFAULT CURRENT_TIMESTAMP
    );
  `);

  const countRow = db.prepare('SELECT COUNT(*) AS count FROM dossiers').get();
  if (countRow.count === 0) {
    const insert = db.prepare(`
      INSERT INTO dossiers (
        owner_name, vehicle_type, brand, chassis_number, engine_number,
        image_url, fee_status, status, license_plate
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
    `);

    insert.run(
      'Nguyễn Huy Phúc',
      'Ô tô con',
      'VinFast VF 8',
      'VF8A2026000131',
      'ENG-VF8-88101',
      'https://images.unsplash.com/photo-1549399542-7e3f8b79c341?w=500',
      'ĐÃ NỘP',
      'ĐÃ DUYỆT',
      '29A-888.12'
    );

    insert.run(
      'Nguyễn Duy Khánh',
      'Xe mô tô',
      'Honda SH 160i',
      'RLHKF4502PY0140',
      'KF45E-238103',
      'https://images.unsplash.com/photo-1558981806-ec527fa84c39?w=500',
      'ĐÃ NỘP',
      'CHỜ DUYỆT',
      null
    );
  }
}

function listDossiers() {
  return db
    .prepare('SELECT * FROM dossiers ORDER BY id DESC')
    .all();
}

function createDossier(data) {
  const stmt = db.prepare(`
    INSERT INTO dossiers (
      owner_name, vehicle_type, brand, chassis_number, engine_number,
      image_url, image_preview, fee_status, status
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'CHỜ DUYỆT')
  `);

  const result = stmt.run(
    data.owner_name,
    data.vehicle_type,
    data.brand,
    data.chassis_number,
    data.engine_number,
    data.image_url || null,
    data.image_preview || null,
    data.fee_status || 'ĐÃ NỘP'
  );

  return db.prepare('SELECT * FROM dossiers WHERE id = ?').get(result.lastInsertRowid);
}

function getDossierById(id) {
  return db.prepare('SELECT * FROM dossiers WHERE id = ?').get(id);
}

function generateRandomPlate() {
  const prefixes = ['29A', '29H', '30K', '30L', '51F', '51K'];
  const prefix = prefixes[Math.floor(Math.random() * prefixes.length)];
  const part1 = String(Math.floor(100 + Math.random() * 900));
  const part2 = String(Math.floor(10 + Math.random() * 90));
  return `${prefix}-${part1}.${part2}`;
}

function approveDossier(id) {
  const dossier = getDossierById(id);
  if (!dossier) return null;

  const plate = dossier.license_plate || generateRandomPlate();
  db.prepare(`UPDATE dossiers SET status = 'ĐÃ DUYỆT', license_plate = ? WHERE id = ?`).run(
    plate,
    id
  );
  return getDossierById(id);
}

function rejectDossier(id) {
  const dossier = getDossierById(id);
  if (!dossier) return null;

  db.prepare(`UPDATE dossiers SET status = 'TỪ CHỐI' WHERE id = ?`).run(id);
  return getDossierById(id);
}

function addAuditLog(entry) {
  const stmt = db.prepare(`
    INSERT INTO url_audit_logs (
      endpoint, input_url, mode, resolved_ip, status, reason, http_status, response_time_ms
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
  `);

  const result = stmt.run(
    entry.endpoint,
    entry.input_url,
    entry.mode,
    entry.resolved_ip || null,
    entry.status,
    entry.reason || null,
    entry.http_status ?? null,
    entry.response_time_ms ?? null
  );

  return db.prepare('SELECT * FROM url_audit_logs WHERE id = ?').get(result.lastInsertRowid);
}

function listAuditLogs(limit = 100) {
  return db
    .prepare('SELECT * FROM url_audit_logs ORDER BY id DESC LIMIT ?')
    .all(limit);
}

function clearAuditLogs() {
  db.prepare('DELETE FROM url_audit_logs').run();
}

module.exports = {
  db,
  initDatabase,
  listDossiers,
  createDossier,
  approveDossier,
  rejectDossier,
  addAuditLog,
  listAuditLogs,
  clearAuditLogs
};
