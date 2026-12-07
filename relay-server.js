#!/usr/bin/env node
/**
 * Zenith relay — крошечный сервер связи для мессенджера.
 * Без зависимостей: только встроенные модули Node (18+).
 *
 * Зачем он нужен: браузеры соединяются напрямую через WebRTC, но в части сетей
 * (мобильный интернет, рабочий Wi-Fi, строгий NAT) прямое соединение не поднимается.
 * Этот сервер просто пересылает пакеты между участниками комнаты, поэтому чат
 * работает всегда, даже когда P2P невозможен.
 *
 * Что он делает:
 *   - раздаёт пакеты всем участникам комнаты;
 *   - хранит последние сообщения комнаты в памяти, чтобы вошедший позже увидел переписку;
 *   - складывает личные сообщения для тех, кто сейчас офлайн, и отдаёт при подключении.
 *
 * Аккаунты: регистрация, вход и профили хранятся в файле DATA_DIR/users.json
 * (пароли — только scrypt-хеши). Сообщения и комнаты на диск по-прежнему не пишутся.
 *
 * Чего он не делает: не читает содержимое сообщений, не занимается видео
 * (звонки остаются на WebRTC).
 *
 * Запуск:   node relay-server.js
 * Порт:     PORT=8080 (по умолчанию 8080)
 * Данные:   DATA_DIR=./data (папка с users.json; на Render подключите Disk и укажите его путь)
 * Проверка: GET /health -> ok
 */

"use strict";
const http = require("http");
const crypto = require("crypto");
const fs = require("fs");
const path = require("path");

const PORT = Number(process.env.PORT || 8080);
const GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
const MAX_FRAME = 512 * 1024;        // максимум на пакет
const ROOM_BACKLOG = Number(process.env.BACKLOG || 300);   // сообщений в памяти на комнату
const MAILBOX_MAX = Number(process.env.MAILBOX || 300);    // личных сообщений на адресата
const KEEP_MS = Number(process.env.KEEP_HOURS || 72) * 3600e3;
const IDLE_MS = 70e3;

const sockets = new Set();           // все живые соединения
const byId = new Map();              // clientId -> Set(conn)
const rooms = new Map();             // room -> Set(conn)
const backlog = new Map();           // room -> [{ts, from, p}]
const mailbox = new Map();           // clientId -> [{ts, from, p}]

/* ---------------- WebSocket (RFC 6455), минимальная реализация ---------------- */
function accept(key) {
  return crypto.createHash("sha1").update(key + GUID).digest("base64");
}
function frame(payload, opcode) {
  const data = Buffer.isBuffer(payload) ? payload : Buffer.from(payload, "utf8");
  const len = data.length;
  let head;
  if (len < 126) {
    head = Buffer.alloc(2);
    head[1] = len;
  } else if (len < 65536) {
    head = Buffer.alloc(4);
    head[1] = 126;
    head.writeUInt16BE(len, 2);
  } else {
    head = Buffer.alloc(10);
    head[1] = 127;
    head.writeBigUInt64BE(BigInt(len), 2);
  }
  head[0] = 0x80 | (opcode || 1);
  return Buffer.concat([head, data]);
}

class Conn {
  constructor(socket) {
    this.socket = socket;
    this.buf = Buffer.alloc(0);
    this.frag = [];
    this.fragOp = 0;
    this.alive = true;
    this.id = null;
    this.rooms = new Set();
    this.lastSeen = Date.now();
    sockets.add(this);
  }
  send(obj) {
    if (!this.alive) return;
    try { this.socket.write(frame(JSON.stringify(obj), 1)); } catch (e) { this.destroy(); }
  }
  ping() { try { this.socket.write(frame(Buffer.alloc(0), 9)); } catch (e) { this.destroy(); } }
  close(code) {
    try {
      const b = Buffer.alloc(2); b.writeUInt16BE(code || 1000, 0);
      this.socket.write(frame(b, 8));
    } catch (e) {}
    this.destroy();
  }
  destroy() {
    if (!this.alive) return;
    this.alive = false;
    sockets.delete(this);
    this.rooms.forEach((r) => leaveRoom(this, r));
    if (this.id && byId.has(this.id)) {
      const s = byId.get(this.id);
      s.delete(this);
      if (!s.size) byId.delete(this.id);
    }
    try { this.socket.destroy(); } catch (e) {}
  }
  feed(chunk) {
    this.lastSeen = Date.now();
    this.buf = this.buf.length ? Buffer.concat([this.buf, chunk]) : chunk;
    for (;;) {
      if (this.buf.length < 2) return;
      const b0 = this.buf[0], b1 = this.buf[1];
      const fin = (b0 & 0x80) !== 0, op = b0 & 0x0f;
      const masked = (b1 & 0x80) !== 0;
      let len = b1 & 0x7f, off = 2;
      if (len === 126) { if (this.buf.length < 4) return; len = this.buf.readUInt16BE(2); off = 4; }
      else if (len === 127) {
        if (this.buf.length < 10) return;
        const big = this.buf.readBigUInt64BE(2);
        if (big > BigInt(MAX_FRAME)) { this.close(1009); return; }
        len = Number(big); off = 10;
      }
      if (len > MAX_FRAME) { this.close(1009); return; }
      if (!masked) { this.close(1002); return; }      // клиент обязан маскировать
      if (this.buf.length < off + 4 + len) return;
      const mask = this.buf.slice(off, off + 4);
      const data = Buffer.from(this.buf.slice(off + 4, off + 4 + len));
      for (let i = 0; i < data.length; i++) data[i] ^= mask[i & 3];
      this.buf = this.buf.slice(off + 4 + len);

      if (op === 8) { this.close(1000); return; }
      if (op === 9) { try { this.socket.write(frame(data, 10)); } catch (e) {} continue; }
      if (op === 10) continue;
      if (op === 0) {
        this.frag.push(data);
        if (fin) { const full = Buffer.concat(this.frag); this.frag = []; this.handle(full, this.fragOp); }
        continue;
      }
      if (!fin) { this.frag = [data]; this.fragOp = op; continue; }
      this.handle(data, op);
    }
  }
  handle(data, op) {
    if (op !== 1) return;
    let msg;
    try { msg = JSON.parse(data.toString("utf8")); } catch (e) { return; }
    if (!msg || typeof msg.t !== "string") return;
    onMessage(this, msg);
  }
}

/* ---------------- комнаты ---------------- */
function joinRoom(conn, room) {
  if (typeof room !== "string" || !room || room.length > 120) return;
  if (conn.rooms.size >= 24) return;
  if (!rooms.has(room)) rooms.set(room, new Set());
  rooms.get(room).add(conn);
  conn.rooms.add(room);

  const items = (backlog.get(room) || []).filter((x) => Date.now() - x.ts < KEEP_MS);
  if (items.length) conn.send({ t: "backlog", room: room, items: items.map((x) => ({ from: x.from, p: x.p })) });
  announce(room);
}
function leaveRoom(conn, room) {
  const set = rooms.get(room);
  if (!set) return;
  set.delete(conn);
  conn.rooms.delete(room);
  if (!set.size) rooms.delete(room);
  else announce(room);
}
function announce(room) {
  const set = rooms.get(room);
  if (!set) return;
  const ids = [];
  set.forEach((c) => { if (c.id && ids.indexOf(c.id) < 0) ids.push(c.id); });
  set.forEach((c) => c.send({ t: "peers", room: room, ids: ids }));
}
function remember(room, from, p) {
  if (!p || (p.t !== "msg" && p.t !== "react" && p.t !== "meta")) return;
  if (!backlog.has(room)) backlog.set(room, []);
  const arr = backlog.get(room);
  arr.push({ ts: Date.now(), from: from, p: p });
  if (arr.length > ROOM_BACKLOG) arr.splice(0, arr.length - ROOM_BACKLOG);
}

/* ---------------- протокол ---------------- */
function onMessage(conn, m) {
  switch (m.t) {
    case "hello": {
      if (typeof m.id !== "string" || !m.id || m.id.length > 80) return;
      if (idOwner.has(m.id)) {       // id зарегистрированного человека: нужен его токен
        const u = userByToken(m.token);
        if (!u || u.id !== m.id) { conn.send({ t: "error", code: "auth", message: "Этот профиль защищён аккаунтом: войдите заново" }); return; }
      }
      conn.id = m.id;
      if (!byId.has(conn.id)) byId.set(conn.id, new Set());
      byId.get(conn.id).add(conn);
      conn.send({ t: "welcome", id: conn.id, server: "zenith-relay/2", time: Date.now() });
      const box = mailbox.get(conn.id);
      if (box && box.length) {
        conn.send({ t: "mail", items: box.map((x) => ({ from: x.from, p: x.p })) });
        mailbox.delete(conn.id);
      }
      if (Array.isArray(m.rooms)) m.rooms.slice(0, 24).forEach((r) => joinRoom(conn, r));
      return;
    }
    case "join": {
      if (!conn.id) return;
      (Array.isArray(m.rooms) ? m.rooms : [m.room]).slice(0, 24).forEach((r) => joinRoom(conn, r));
      return;
    }
    case "leave": {
      (Array.isArray(m.rooms) ? m.rooms : [m.room]).forEach((r) => leaveRoom(conn, r));
      return;
    }
    case "pub": {
      if (!conn.id || !conn.rooms.has(m.room) || !m.p) return;
      remember(m.room, conn.id, m.p);
      const set = rooms.get(m.room);
      if (!set) return;
      set.forEach((c) => { if (c !== conn) c.send({ t: "pub", room: m.room, from: conn.id, p: m.p }); });
      return;
    }
    case "dm": {
      if (!conn.id || typeof m.to !== "string" || !m.p) return;
      const targets = byId.get(m.to);
      if (targets && targets.size) {
        targets.forEach((c) => c.send({ t: "dm", from: conn.id, p: m.p }));
      } else if (m.p.t === "msg" || m.p.t === "dmmsg") {
        if (!mailbox.has(m.to)) mailbox.set(m.to, []);
        const box = mailbox.get(m.to);
        box.push({ ts: Date.now(), from: conn.id, p: m.p });
        if (box.length > MAILBOX_MAX) box.splice(0, box.length - MAILBOX_MAX);
        conn.send({ t: "queued", to: m.to });
      }
      return;
    }
    case "ping":
      conn.send({ t: "pong", time: Date.now() });
      return;
  }
}

/* ---------------- аккаунты ---------------- */
const DATA_DIR = process.env.DATA_DIR || path.join(__dirname, "data");
const DB_FILE = path.join(DATA_DIR, "users.json");
const SESSION_MS = 90 * 864e5;
const MAX_BODY = 300 * 1024;
let db = { users: {}, sessions: {} };       // users: login -> аккаунт; sessions: sha256(token) -> {login, ts}
const idOwner = new Map();                  // clientId -> login

function loadDb() {
  try {
    const j = JSON.parse(fs.readFileSync(DB_FILE, "utf8"));
    if (j && j.users) db = { users: j.users, sessions: j.sessions || {} };
  } catch (e) { if (e.code !== "ENOENT") console.error("Не удалось прочитать базу:", e.message); }
  Object.keys(db.users).forEach((l) => idOwner.set(db.users[l].id, l));
}
function flushDb() {
  try {
    fs.mkdirSync(DATA_DIR, { recursive: true });
    const tmp = DB_FILE + ".tmp";
    fs.writeFileSync(tmp, JSON.stringify(db));
    fs.renameSync(tmp, DB_FILE);
  } catch (e) { console.error("Не удалось сохранить базу:", e.message); }
}
let saveTimer = null;
function saveDb() {
  if (saveTimer) return;
  saveTimer = setTimeout(() => { saveTimer = null; flushDb(); }, 300);
}
function sha(s) { return crypto.createHash("sha256").update(s).digest("hex"); }
function hashPass(pass, salt) {
  return new Promise((res, rej) => crypto.scrypt(pass, salt, 32, (e, k) => (e ? rej(e) : res(k))));
}
async function checkPass(user, pass) {
  const got = await hashPass(pass, user.salt);
  const want = Buffer.from(user.hash, "base64");
  return got.length === want.length && crypto.timingSafeEqual(got, want);
}
async function setPass(user, pass) {
  user.salt = crypto.randomBytes(16).toString("base64");
  user.hash = (await hashPass(pass, user.salt)).toString("base64");
}
function newSession(login) {
  const token = crypto.randomBytes(32).toString("base64url");
  db.sessions[sha(token)] = { login: login, ts: Date.now() };
  saveDb();
  return token;
}
function userByToken(token) {
  if (typeof token !== "string" || !token) return null;
  const s = db.sessions[sha(token)];
  if (!s) return null;
  if (Date.now() - s.ts > SESSION_MS) { delete db.sessions[sha(token)]; saveDb(); return null; }
  return db.users[s.login] || null;
}
function cleanProfile(p, user) {
  p = p && typeof p === "object" ? p : {};
  const a = p.avatar && typeof p.avatar === "object" ? p.avatar : {};
  const type = ["initials", "emoji", "image"].indexOf(a.type) >= 0 ? a.type : "initials";
  const image = typeof a.image === "string" && a.image.indexOf("data:image/") === 0 && a.image.length <= 150000 ? a.image : "";
  return {
    name: String(p.name || "").trim().slice(0, 30) || (user ? user.profile.name : "Без имени"),
    tag: String(p.tag || "").toLowerCase().replace(/[^a-z0-9_]+/g, "").slice(0, 20),
    bio: String(p.bio || "").trim().slice(0, 200),
    avatar: { type: type === "image" && !image ? "initials" : type, emoji: String(a.emoji || "").slice(0, 8), image: image, color: String(a.color || "").slice(0, 40) }
  };
}
function publicProfile(u) { return Object.assign({ id: u.id }, u.profile); }

const hits = new Map();                     // ключ -> [время попыток]
function limited(key, max, windowMs) {
  const t = Date.now();
  const arr = (hits.get(key) || []).filter((x) => t - x < windowMs);
  if (arr.length >= max) { hits.set(key, arr); return true; }
  arr.push(t); hits.set(key, arr);
  return false;
}
function clientIp(req) {
  return String(req.headers["x-forwarded-for"] || "").split(",")[0].trim() || req.socket.remoteAddress || "?";
}
function readJson(req) {
  return new Promise((resolve, reject) => {
    let size = 0; const parts = [];
    req.on("data", (c) => { size += c.length; if (size > MAX_BODY) { reject(new Error("big")); req.destroy(); } else parts.push(c); });
    req.on("end", () => { try { resolve(JSON.parse(Buffer.concat(parts).toString("utf8") || "{}")); } catch (e) { reject(new Error("json")); } });
    req.on("error", reject);
  });
}
function reply(res, code, obj) {
  res.writeHead(code, {
    "content-type": "application/json; charset=utf-8",
    "access-control-allow-origin": "*",
    "access-control-allow-headers": "content-type, authorization",
    "access-control-allow-methods": "GET, POST, PUT, OPTIONS",
    "cache-control": "no-store"
  });
  res.end(JSON.stringify(obj));
}
function fail(res, code, message) { reply(res, code, { ok: false, message: message }); }
function bearer(req) { const h = String(req.headers.authorization || ""); return h.indexOf("Bearer ") === 0 ? h.slice(7) : ""; }

async function api(req, res, route) {
  const ip = clientIp(req);
  if (req.method === "OPTIONS") return reply(res, 204, {});
  let body = {};
  if (req.method === "POST" || req.method === "PUT") {
    try { body = await readJson(req); } catch (e) { return fail(res, 400, "Некорректный запрос"); }
  }

  if (route === "register" && req.method === "POST") {
    if (limited("reg:" + ip, 10, 3600e3)) return fail(res, 429, "Слишком много попыток. Попробуйте позже");
    const login = String(body.login || "").toLowerCase();
    const pass = String(body.pass || "");
    const id = body.profile && body.profile.id;
    if (!/^[a-z0-9_]{3,20}$/.test(login)) return fail(res, 400, "Логин: 3–20 символов, латиница, цифры и «_»");
    if (pass.length < 6 || pass.length > 200) return fail(res, 400, "Пароль должен быть от 6 символов");
    if (typeof id !== "string" || !id || id.length > 80) return fail(res, 400, "Нет идентификатора профиля");
    if (db.users[login]) return fail(res, 409, "Этот логин уже занят");
    if (idOwner.has(id)) return fail(res, 409, "Этот профиль уже привязан к другому аккаунту");
    const user = { id: id, login: login, created: Date.now(), profile: null };
    user.profile = cleanProfile(body.profile, null);
    await setPass(user, pass);
    if (db.users[login] || idOwner.has(id)) return fail(res, 409, "Этот логин уже занят");   // гонка двух запросов
    db.users[login] = user; idOwner.set(id, login);
    const token = newSession(login);
    saveDb();
    return reply(res, 200, { ok: true, token: token, login: login, profile: publicProfile(user) });
  }

  if (route === "login" && req.method === "POST") {
    const login = String(body.login || "").toLowerCase();
    if (limited("ip:" + ip, 30, 600e3) || limited("lg:" + login, 8, 600e3)) return fail(res, 429, "Слишком много попыток. Подождите несколько минут");
    const user = db.users[login];
    // Хешируем и для несуществующего логина, чтобы ответ не выдавал, есть ли он.
    const ok = user ? await checkPass(user, String(body.pass || "")) : (await hashPass(String(body.pass || ""), "x"), false);
    if (!ok) return fail(res, 401, "Неверный логин или пароль");
    return reply(res, 200, { ok: true, token: newSession(login), login: login, profile: publicProfile(user) });
  }

  const user = userByToken(bearer(req));
  if (!user) return fail(res, 401, "Нужно войти заново");

  if (route === "me" && req.method === "GET") return reply(res, 200, { ok: true, login: user.login, profile: publicProfile(user) });

  if (route === "profile" && req.method === "PUT") {
    user.profile = cleanProfile(body.profile, user);
    saveDb();
    return reply(res, 200, { ok: true, profile: publicProfile(user) });
  }

  if (route === "password" && req.method === "POST") {
    if (limited("pw:" + user.login, 8, 600e3)) return fail(res, 429, "Слишком много попыток. Подождите несколько минут");
    const pass = String(body.pass || "");
    if (pass.length < 6 || pass.length > 200) return fail(res, 400, "Новый пароль должен быть от 6 символов");
    if (!(await checkPass(user, String(body.old || "")))) return fail(res, 403, "Текущий пароль неверный");
    await setPass(user, pass);
    const keep = sha(bearer(req));
    Object.keys(db.sessions).forEach((k) => { if (db.sessions[k].login === user.login && k !== keep) delete db.sessions[k]; });
    saveDb();
    return reply(res, 200, { ok: true });
  }

  if (route === "logout" && req.method === "POST") {
    delete db.sessions[sha(bearer(req))];
    saveDb();
    return reply(res, 200, { ok: true });
  }
  return fail(res, 404, "Не найдено");
}
loadDb();
process.on("SIGTERM", () => { flushDb(); process.exit(0); });
process.on("SIGINT", () => { flushDb(); process.exit(0); });

/* ---------------- HTTP + апгрейд ---------------- */
const server = http.createServer((req, res) => {
  const pathname = String(req.url || "").split("?")[0];
  if (pathname.indexOf("/api/") === 0) {
    api(req, res, pathname.slice(5)).catch((e) => { console.error("api:", e && e.message); if (!res.headersSent) fail(res, 500, "Ошибка сервера"); });
    return;
  }
  if (req.url === "/health" || req.url === "/") {
    res.writeHead(200, { "content-type": "application/json; charset=utf-8", "access-control-allow-origin": "*" });
    res.end(JSON.stringify({
      ok: true, server: "zenith-relay/2", accounts: Object.keys(db.users).length,
      clients: sockets.size, rooms: rooms.size,
      uptime: Math.round(process.uptime())
    }));
    return;
  }
  res.writeHead(404); res.end("not found");
});

server.on("upgrade", (req, socket) => {
  const key = req.headers["sec-websocket-key"];
  if (!key || (req.headers.upgrade || "").toLowerCase() !== "websocket") { socket.destroy(); return; }
  socket.write(
    "HTTP/1.1 101 Switching Protocols\r\n" +
    "Upgrade: websocket\r\n" +
    "Connection: Upgrade\r\n" +
    "Sec-WebSocket-Accept: " + accept(key) + "\r\n\r\n"
  );
  socket.setNoDelay(true);
  const conn = new Conn(socket);
  socket.on("data", (c) => { try { conn.feed(c); } catch (e) { conn.destroy(); } });
  socket.on("error", () => conn.destroy());
  socket.on("close", () => conn.destroy());
});

setInterval(() => {
  const t = Date.now();
  sockets.forEach((c) => {
    if (t - c.lastSeen > IDLE_MS * 2) c.destroy();
    else c.ping();
  });
  Object.keys(db.sessions).forEach((k) => { if (t - db.sessions[k].ts > SESSION_MS) delete db.sessions[k]; });
  hits.forEach((arr, k) => { if (!arr.length || t - arr[arr.length - 1] > 3600e3) hits.delete(k); });
  mailbox.forEach((arr, id) => {
    const keep = arr.filter((x) => t - x.ts < KEEP_MS);
    if (keep.length) mailbox.set(id, keep); else mailbox.delete(id);
  });
  backlog.forEach((arr, room) => {
    const keep = arr.filter((x) => t - x.ts < KEEP_MS);
    if (keep.length) backlog.set(room, keep); else backlog.delete(room);
  });
}, 30000).unref?.();

server.listen(PORT, () => {
  console.log("Zenith relay слушает порт " + PORT + ", аккаунтов: " + Object.keys(db.users).length + ", база: " + DB_FILE);
});
