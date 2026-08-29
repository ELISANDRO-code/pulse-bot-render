import express from 'express';
import helmet from 'helmet';
import cookieParser from 'cookie-parser';
import rateLimit from 'express-rate-limit';
import jwt from 'jsonwebtoken';
import bcrypt from 'bcryptjs';
import path from 'path';
import { fileURLToPath } from 'url';
import { db, ensureBootstrapAdmin, audit } from './src/db.js';

const app = express();
const PORT = Number(process.env.PORT || 3000);
const JWT_SECRET = process.env.JWT_SECRET;
if (!JWT_SECRET || JWT_SECRET.length < 32) {
  throw new Error('JWT_SECRET obrigatório e deve ter pelo menos 32 caracteres.');
}

ensureBootstrapAdmin();

app.use(helmet({ contentSecurityPolicy: false }));
app.use(express.json({ limit: '2mb' }));
app.use(cookieParser());
app.use(rateLimit({ windowMs: 15 * 60 * 1000, limit: 300, standardHeaders: true, legacyHeaders: false }));

const __dirname = path.dirname(fileURLToPath(import.meta.url));
app.use(express.static(path.join(__dirname, 'public')));

function sign(user) {
  return jwt.sign({ sub: user.id, role: user.role, name: user.name, email: user.email }, JWT_SECRET, { expiresIn: '12h' });
}
function auth(req, res, next) {
  const raw = req.cookies.pulse_session || req.headers.authorization?.replace(/^Bearer\s+/i, '');
  if (!raw) return res.status(401).json({ error: 'unauthorized' });
  try { req.user = jwt.verify(raw, JWT_SECRET); next(); }
  catch { return res.status(401).json({ error: 'invalid_session' }); }
}
function roles(...allowed) {
  return (req, res, next) => allowed.includes(req.user.role) ? next() : res.status(403).json({ error: 'forbidden' });
}
function safeUser(row) {
  if (!row) return null;
  return { id: row.id, name: row.name, email: row.email, role: row.role, status: row.status, created_at: row.created_at };
}

app.get('/health', (_req, res) => res.json({ ok: true, service: 'pulse-command-center', time: new Date().toISOString() }));

app.post('/api/auth/login', rateLimit({ windowMs: 15 * 60 * 1000, limit: 12 }), (req, res) => {
  const email = String(req.body.email || '').trim().toLowerCase();
  const password = String(req.body.password || '');
  const user = db.prepare('SELECT * FROM users WHERE email=?').get(email);
  if (!user || !bcrypt.compareSync(password, user.password_hash)) {
    audit(user?.id, 'LOGIN_FAILED', 'user', user?.id, { email });
    return res.status(401).json({ error: 'credenciais_invalidas' });
  }
  db.prepare("UPDATE users SET status='online' WHERE id=?").run(user.id);
  audit(user.id, 'LOGIN', 'user', user.id);
  res.cookie('pulse_session', sign(user), { httpOnly: true, sameSite: 'strict', secure: process.env.NODE_ENV === 'production', maxAge: 12 * 60 * 60 * 1000 });
  res.json({ user: { ...safeUser(user), status: 'online' } });
});

app.post('/api/auth/logout', auth, (req, res) => {
  db.prepare("UPDATE users SET status='offline' WHERE id=?").run(req.user.sub);
  audit(req.user.sub, 'LOGOUT', 'user', req.user.sub);
  res.clearCookie('pulse_session');
  res.json({ ok: true });
});
app.get('/api/me', auth, (req, res) => {
  const user = db.prepare('SELECT * FROM users WHERE id=?').get(req.user.sub);
  res.json({ user: safeUser(user) });
});

app.get('/api/dashboard', auth, (req, res) => {
  const counts = db.prepare(`SELECT
    SUM(CASE WHEN status='open' THEN 1 ELSE 0 END) open,
    SUM(CASE WHEN status='waiting_human' THEN 1 ELSE 0 END) waiting_human,
    SUM(CASE WHEN priority='urgent' AND status!='resolved' THEN 1 ELSE 0 END) urgent,
    SUM(CASE WHEN ai_enabled=1 AND status!='resolved' THEN 1 ELSE 0 END) ai_active,
    SUM(CASE WHEN assigned_user_id=? AND status!='resolved' THEN 1 ELSE 0 END) mine
    FROM conversations`).get(req.user.sub);
  const team = db.prepare("SELECT id,name,email,role,status FROM users ORDER BY status='online' DESC,name").all();
  const stages = db.prepare('SELECT crm_stage, COUNT(*) n FROM contacts GROUP BY crm_stage ORDER BY n DESC').all();
  res.json({ counts, team, stages });
});

app.get('/api/conversations', auth, (req, res) => {
  const { status, priority, queue, mine, search } = req.query;
  const clauses = [], params = [];
  if (status) { clauses.push('c.status=?'); params.push(status); }
  if (priority) { clauses.push('c.priority=?'); params.push(priority); }
  if (queue) { clauses.push('c.queue=?'); params.push(queue); }
  if (mine === '1') { clauses.push('c.assigned_user_id=?'); params.push(req.user.sub); }
  if (search) { clauses.push('(co.name LIKE ? OR co.phone LIKE ? OR c.ai_summary LIKE ?)'); const q=`%${search}%`; params.push(q,q,q); }
  const where = clauses.length ? 'WHERE ' + clauses.join(' AND ') : '';
  const rows = db.prepare(`SELECT c.*, co.name contact_name, co.phone, co.email contact_email, co.crm_stage,
    u.name assigned_name,
    (SELECT body FROM messages m WHERE m.conversation_id=c.id ORDER BY m.id DESC LIMIT 1) last_message,
    (SELECT created_at FROM messages m WHERE m.conversation_id=c.id ORDER BY m.id DESC LIMIT 1) last_message_at
    FROM conversations c JOIN contacts co ON co.id=c.contact_id
    LEFT JOIN users u ON u.id=c.assigned_user_id ${where}
    ORDER BY CASE c.priority WHEN 'urgent' THEN 0 WHEN 'high' THEN 1 ELSE 2 END, COALESCE(last_message_at,c.updated_at) DESC LIMIT 250`).all(...params);
  res.json({ conversations: rows });
});

app.get('/api/conversations/:id', auth, (req, res) => {
  const c = db.prepare(`SELECT c.*,co.name contact_name,co.phone,co.email contact_email,co.crm_stage,co.tags contact_tags,co.notes contact_notes,u.name assigned_name
    FROM conversations c JOIN contacts co ON co.id=c.contact_id LEFT JOIN users u ON u.id=c.assigned_user_id WHERE c.id=?`).get(req.params.id);
  if (!c) return res.status(404).json({ error: 'not_found' });
  const messages = db.prepare('SELECT m.*,u.name sender_name FROM messages m LEFT JOIN users u ON u.id=m.sender_user_id WHERE conversation_id=? ORDER BY id ASC').all(req.params.id);
  const tags = db.prepare('SELECT tag FROM conversation_tags WHERE conversation_id=? ORDER BY tag').all(req.params.id).map(x=>x.tag);
  res.json({ conversation: c, messages, tags });
});

app.post('/api/conversations/:id/send', auth, (req, res) => {
  const body = String(req.body.body || '').trim();
  if (!body) return res.status(400).json({ error: 'mensagem_vazia' });
  const conv = db.prepare('SELECT * FROM conversations WHERE id=?').get(req.params.id);
  if (!conv) return res.status(404).json({ error: 'not_found' });
  const info = db.prepare("INSERT INTO messages (conversation_id,direction,sender_type,sender_user_id,body) VALUES (?,'out','agent',?,?)").run(req.params.id, req.user.sub, body);
  db.prepare("UPDATE conversations SET assigned_user_id=?,ai_enabled=0,status='open',updated_at=CURRENT_TIMESTAMP WHERE id=?").run(req.user.sub, req.params.id);
  audit(req.user.sub, 'MESSAGE_SENT', 'conversation', req.params.id, { messageId: info.lastInsertRowid });
  // TODO: Adapter de canal oficial envia esta mensagem ao WhatsApp/Instagram/etc.
  res.json({ ok: true, message_id: info.lastInsertRowid });
});

app.post('/api/conversations/:id/takeover', auth, (req, res) => {
  db.prepare("UPDATE conversations SET assigned_user_id=?, ai_enabled=0, status='open', updated_at=CURRENT_TIMESTAMP WHERE id=?").run(req.user.sub, req.params.id);
  audit(req.user.sub, 'HUMAN_TAKEOVER', 'conversation', req.params.id);
  res.json({ ok: true });
});
app.post('/api/conversations/:id/ai', auth, (req, res) => {
  const enabled = req.body.enabled ? 1 : 0;
  db.prepare('UPDATE conversations SET ai_enabled=?,updated_at=CURRENT_TIMESTAMP WHERE id=?').run(enabled, req.params.id);
  audit(req.user.sub, enabled ? 'AI_ENABLED' : 'AI_DISABLED', 'conversation', req.params.id);
  res.json({ ok: true, ai_enabled: !!enabled });
});
app.post('/api/conversations/:id/assign', auth, (req, res) => {
  const userId = req.body.user_id == null ? null : Number(req.body.user_id);
  if (userId && !db.prepare('SELECT id FROM users WHERE id=?').get(userId)) return res.status(400).json({ error: 'usuario_invalido' });
  db.prepare('UPDATE conversations SET assigned_user_id=?,status=?,updated_at=CURRENT_TIMESTAMP WHERE id=?').run(userId, userId ? 'open' : 'waiting_human', req.params.id);
  audit(req.user.sub, 'ASSIGNED', 'conversation', req.params.id, { userId });
  res.json({ ok: true });
});
app.post('/api/conversations/:id/state', auth, (req, res) => {
  const allowedStatus = ['open','waiting_human','pending','resolved'];
  const allowedPriority = ['low','normal','high','urgent'];
  const status = req.body.status;
  const priority = req.body.priority;
  if (status && !allowedStatus.includes(status)) return res.status(400).json({ error: 'status_invalido' });
  if (priority && !allowedPriority.includes(priority)) return res.status(400).json({ error: 'prioridade_invalida' });
  if (status) db.prepare("UPDATE conversations SET status=?,resolved_at=CASE WHEN ?='resolved' THEN CURRENT_TIMESTAMP ELSE resolved_at END,updated_at=CURRENT_TIMESTAMP WHERE id=?").run(status,status,req.params.id);
  if (priority) db.prepare('UPDATE conversations SET priority=?,updated_at=CURRENT_TIMESTAMP WHERE id=?').run(priority,req.params.id);
  audit(req.user.sub, 'STATE_CHANGED', 'conversation', req.params.id, { status, priority });
  res.json({ ok: true });
});
app.post('/api/conversations/:id/tags', auth, (req, res) => {
  const tag = String(req.body.tag || '').trim().slice(0,40);
  if (!tag) return res.status(400).json({ error:'tag_invalida' });
  db.prepare('INSERT OR IGNORE INTO conversation_tags (conversation_id,tag) VALUES (?,?)').run(req.params.id, tag);
  audit(req.user.sub, 'TAG_ADDED', 'conversation', req.params.id, { tag });
  res.json({ ok:true });
});

app.patch('/api/contacts/:id', auth, (req, res) => {
  const allowedStages = ['novo','qualificado','orcamento','agendamento','fechado','pago','pos_venda','perdido'];
  if (req.body.crm_stage && !allowedStages.includes(req.body.crm_stage)) return res.status(400).json({ error:'etapa_invalida' });
  const current = db.prepare('SELECT * FROM contacts WHERE id=?').get(req.params.id);
  if (!current) return res.status(404).json({ error:'not_found' });
  const next = {
    name: req.body.name ?? current.name,
    email: req.body.email ?? current.email,
    crm_stage: req.body.crm_stage ?? current.crm_stage,
    notes: req.body.notes ?? current.notes,
    opt_out: req.body.opt_out == null ? current.opt_out : (req.body.opt_out ? 1 : 0)
  };
  db.prepare('UPDATE contacts SET name=?,email=?,crm_stage=?,notes=?,opt_out=?,updated_at=CURRENT_TIMESTAMP WHERE id=?')
    .run(next.name,next.email,next.crm_stage,next.notes,next.opt_out,req.params.id);
  audit(req.user.sub,'CONTACT_UPDATED','contact',req.params.id,next);
  res.json({ ok:true });
});

app.get('/api/users', auth, roles('admin','supervisor'), (_req,res) => res.json({ users: db.prepare('SELECT id,name,email,role,status,created_at FROM users ORDER BY name').all() }));
app.post('/api/users', auth, roles('admin'), (req,res) => {
  const name=String(req.body.name||'').trim(), email=String(req.body.email||'').trim().toLowerCase(), password=String(req.body.password||''), role=String(req.body.role||'agent');
  if (!name || !email || password.length < 10 || !['admin','supervisor','agent'].includes(role)) return res.status(400).json({ error:'dados_invalidos' });
  try {
    const info=db.prepare('INSERT INTO users(name,email,password_hash,role) VALUES (?,?,?,?)').run(name,email,bcrypt.hashSync(password,12),role);
    audit(req.user.sub,'USER_CREATED','user',info.lastInsertRowid,{name,email,role});
    res.status(201).json({ ok:true,id:info.lastInsertRowid });
  } catch(e) { res.status(409).json({ error:'email_em_uso' }); }
});
app.patch('/api/users/:id/status', auth, (req,res) => {
  if (Number(req.params.id)!==Number(req.user.sub) && !['admin','supervisor'].includes(req.user.role)) return res.status(403).json({error:'forbidden'});
  const status=String(req.body.status||'');
  if (!['online','busy','away','offline'].includes(status)) return res.status(400).json({error:'status_invalido'});
  db.prepare('UPDATE users SET status=? WHERE id=?').run(status,req.params.id);
  audit(req.user.sub,'USER_STATUS','user',req.params.id,{status}); res.json({ok:true});
});

app.get('/api/canned-replies', auth, (_req,res)=>res.json({ replies:db.prepare('SELECT * FROM canned_replies ORDER BY shortcut').all() }));
app.post('/api/canned-replies', auth, roles('admin','supervisor'), (req,res)=>{
  const shortcut=String(req.body.shortcut||'').trim().replace(/^\//,''), title=String(req.body.title||'').trim(), body=String(req.body.body||'').trim();
  if(!shortcut||!title||!body)return res.status(400).json({error:'dados_invalidos'});
  try { const r=db.prepare('INSERT INTO canned_replies(shortcut,title,body,created_by) VALUES(?,?,?,?)').run(shortcut,title,body,req.user.sub); audit(req.user.sub,'CANNED_REPLY_CREATED','canned_reply',r.lastInsertRowid); res.status(201).json({ok:true}); }
  catch { res.status(409).json({error:'atalho_em_uso'}); }
});

app.get('/api/audit', auth, roles('admin','supervisor'), (req,res)=>{
  const rows=db.prepare(`SELECT a.*,u.name user_name FROM audit_log a LEFT JOIN users u ON u.id=a.user_id ORDER BY a.id DESC LIMIT 500`).all();
  res.json({audit:rows});
});

// Entrada interna para o conector da Elisa/bot. Protegida por chave separada.
app.post('/api/internal/events/message', (req,res)=>{
  if (!process.env.BOT_EVENT_SECRET || req.headers['x-pulse-event-secret'] !== process.env.BOT_EVENT_SECRET) return res.status(401).json({error:'unauthorized'});
  const phone=String(req.body.phone||'').trim(); const name=String(req.body.name||'Cliente').trim(); const body=String(req.body.body||'').trim();
  if(!phone||!body)return res.status(400).json({error:'dados_invalidos'});
  let contact=db.prepare('SELECT * FROM contacts WHERE phone=?').get(phone);
  if(!contact){ const r=db.prepare('INSERT INTO contacts(name,phone) VALUES(?,?)').run(name,phone); contact=db.prepare('SELECT * FROM contacts WHERE id=?').get(r.lastInsertRowid); }
  let conv=db.prepare("SELECT * FROM conversations WHERE contact_id=? AND status!='resolved' ORDER BY id DESC LIMIT 1").get(contact.id);
  if(!conv){ const r=db.prepare("INSERT INTO conversations(contact_id,status,queue,unread_count) VALUES(?,'open','geral',1)").run(contact.id); conv=db.prepare('SELECT * FROM conversations WHERE id=?').get(r.lastInsertRowid); }
  db.prepare("INSERT INTO messages(conversation_id,direction,sender_type,body) VALUES(?,'in','customer',?)").run(conv.id,body);
  db.prepare('UPDATE conversations SET unread_count=unread_count+1,updated_at=CURRENT_TIMESTAMP WHERE id=?').run(conv.id);
  res.json({ok:true,conversation_id:conv.id,ai_enabled:!!conv.ai_enabled});
});

app.get('*', (_req,res)=>res.sendFile(path.join(__dirname,'public','index.html')));
app.use((err,_req,res,_next)=>{ console.error(err); res.status(500).json({error:'internal_error'}); });
app.listen(PORT,()=>console.log(`Pulse Command Center na porta ${PORT}`));
