import Database from 'better-sqlite3';
import bcrypt from 'bcryptjs';
import fs from 'fs';

const dbPath = process.env.DB_PATH || './data/pulse-command-center.db';
fs.mkdirSync(new URL('../data/', import.meta.url), { recursive: true });
export const db = new Database(dbPath);
db.pragma('journal_mode = WAL');
db.pragma('foreign_keys = ON');

db.exec(`
CREATE TABLE IF NOT EXISTS users (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  name TEXT NOT NULL,
  email TEXT UNIQUE NOT NULL,
  password_hash TEXT NOT NULL,
  role TEXT NOT NULL CHECK(role IN ('admin','supervisor','agent')) DEFAULT 'agent',
  status TEXT NOT NULL DEFAULT 'offline',
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS contacts (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  name TEXT,
  phone TEXT UNIQUE,
  email TEXT,
  crm_stage TEXT NOT NULL DEFAULT 'novo',
  tags TEXT NOT NULL DEFAULT '[]',
  notes TEXT,
  opt_out INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS conversations (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  contact_id INTEGER NOT NULL,
  channel TEXT NOT NULL DEFAULT 'whatsapp',
  status TEXT NOT NULL DEFAULT 'open',
  priority TEXT NOT NULL DEFAULT 'normal',
  assigned_user_id INTEGER,
  ai_enabled INTEGER NOT NULL DEFAULT 1,
  sentiment TEXT NOT NULL DEFAULT 'neutral',
  ai_summary TEXT,
  queue TEXT NOT NULL DEFAULT 'geral',
  unread_count INTEGER NOT NULL DEFAULT 0,
  first_response_at TEXT,
  resolved_at TEXT,
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  FOREIGN KEY(contact_id) REFERENCES contacts(id),
  FOREIGN KEY(assigned_user_id) REFERENCES users(id)
);
CREATE TABLE IF NOT EXISTS messages (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  conversation_id INTEGER NOT NULL,
  direction TEXT NOT NULL CHECK(direction IN ('in','out','system')),
  sender_type TEXT NOT NULL CHECK(sender_type IN ('customer','ai','agent','system')),
  sender_user_id INTEGER,
  body TEXT,
  media_url TEXT,
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  FOREIGN KEY(conversation_id) REFERENCES conversations(id),
  FOREIGN KEY(sender_user_id) REFERENCES users(id)
);
CREATE TABLE IF NOT EXISTS conversation_tags (
  conversation_id INTEGER NOT NULL,
  tag TEXT NOT NULL,
  PRIMARY KEY(conversation_id, tag),
  FOREIGN KEY(conversation_id) REFERENCES conversations(id)
);
CREATE TABLE IF NOT EXISTS audit_log (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER,
  action TEXT NOT NULL,
  entity_type TEXT NOT NULL,
  entity_id TEXT,
  metadata TEXT NOT NULL DEFAULT '{}',
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  FOREIGN KEY(user_id) REFERENCES users(id)
);
CREATE TABLE IF NOT EXISTS canned_replies (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  shortcut TEXT UNIQUE NOT NULL,
  title TEXT NOT NULL,
  body TEXT NOT NULL,
  created_by INTEGER,
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  FOREIGN KEY(created_by) REFERENCES users(id)
);
CREATE INDEX IF NOT EXISTS idx_conversations_status ON conversations(status);
CREATE INDEX IF NOT EXISTS idx_conversations_assignee ON conversations(assigned_user_id);
CREATE INDEX IF NOT EXISTS idx_messages_conversation ON messages(conversation_id, created_at);
CREATE INDEX IF NOT EXISTS idx_audit_created ON audit_log(created_at);
`);

export function ensureBootstrapAdmin() {
  const row = db.prepare('SELECT COUNT(*) AS n FROM users').get();
  if (row.n > 0) return;
  const email = process.env.BOOTSTRAP_ADMIN_EMAIL || 'admin@pulsetech.local';
  const password = process.env.BOOTSTRAP_ADMIN_PASSWORD;
  if (!password) {
    console.warn('[SECURITY] BOOTSTRAP_ADMIN_PASSWORD ausente. Nenhum usuário inicial foi criado.');
    return;
  }
  const hash = bcrypt.hashSync(password, 12);
  db.prepare('INSERT INTO users (name,email,password_hash,role,status) VALUES (?,?,?,?,?)')
    .run('Administrador Pulse', email.toLowerCase(), hash, 'admin', 'online');
  console.log(`[BOOTSTRAP] Administrador criado: ${email}`);
}

export function audit(userId, action, entityType, entityId = null, metadata = {}) {
  db.prepare('INSERT INTO audit_log (user_id,action,entity_type,entity_id,metadata) VALUES (?,?,?,?,?)')
    .run(userId || null, action, entityType, entityId == null ? null : String(entityId), JSON.stringify(metadata || {}));
}
