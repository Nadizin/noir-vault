'use strict';

const http = require('node:http');
const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const { URL } = require('node:url');

const {
  atomicWriteFile,
  ensureMasterKey,
  encryptJSON,
  decryptJSON,
  hashPassword,
  verifyPassword,
} = require('./lib/crypto');
const { parseBrowserCSV, exportToCSV } = require('./lib/csv');

const PORT = Number(process.env.PORT || 3090);
const HOST = '0.0.0.0';
const DATA_DIR = path.resolve(process.env.DATA_DIR || path.join(__dirname, 'data'));
const BACKUPS_DIR = path.join(DATA_DIR, 'backups');
const PUBLIC_DIR = path.join(__dirname, 'public');
const AUTH_FILE = path.join(DATA_DIR, 'auth.json');
const VAULT_FILE = path.join(DATA_DIR, 'vault.enc');

const SESSION_COOKIE = 'noir_session';
const SESSION_TTL_MS = 7 * 24 * 60 * 60 * 1000; // 7 days
const RATE_WINDOW_MS = 15 * 60 * 1000; // 15 minutes
const RATE_MAX_ATTEMPTS = 10;

const sessions = new Map(); // token -> { username, expiresAt }
const loginAttempts = new Map(); // ip -> { count, resetAt }

let masterKey = null;
let vaultData = null;
let authData = null;

function ensureDirs() {
  if (!fs.existsSync(DATA_DIR)) fs.mkdirSync(DATA_DIR, { recursive: true });
  if (!fs.existsSync(BACKUPS_DIR)) fs.mkdirSync(BACKUPS_DIR, { recursive: true });
}

function loadOrInitAuth() {
  if (fs.existsSync(AUTH_FILE)) {
    const parsed = JSON.parse(fs.readFileSync(AUTH_FILE, 'utf8'));
    if (parsed && parsed.username && parsed.passwordHash) {
      return parsed;
    }
  }
  const envUser = (process.env.VAULT_USER || '').trim();
  const envPass = process.env.VAULT_PASS || '';
  if (envUser && envPass) {
    const initial = {
      username: envUser,
      passwordHash: hashPassword(envPass),
      updatedAt: new Date().toISOString(),
    };
    atomicWriteFile(AUTH_FILE, JSON.stringify(initial, null, 2), 0o600);
    return initial;
  }
  return null;
}

function saveAuth(nextAuth) {
  authData = nextAuth;
  atomicWriteFile(AUTH_FILE, JSON.stringify(authData, null, 2), 0o600);
}

function loadOrInitVault() {
  if (fs.existsSync(VAULT_FILE)) {
    const raw = fs.readFileSync(VAULT_FILE);
    const parsed = decryptJSON(raw, masterKey);
    if (!Array.isArray(parsed.items)) parsed.items = [];
    return parsed;
  }
  const initial = {
    version: 1,
    updatedAt: new Date().toISOString(),
    items: [],
  };
  atomicWriteFile(VAULT_FILE, encryptJSON(initial, masterKey), 0o600);
  return initial;
}

function saveVault() {
  vaultData.updatedAt = new Date().toISOString();
  const encrypted = encryptJSON(vaultData, masterKey);
  atomicWriteFile(VAULT_FILE, encrypted, 0o600);
}

function backupVault() {
  if (!fs.existsSync(VAULT_FILE)) return;
  const stamp = new Date().toISOString().replace(/[:.]/g, '-');
  const dest = path.join(BACKUPS_DIR, `vault-${stamp}.enc`);
  fs.copyFileSync(VAULT_FILE, dest);

  // Keep latest 10 backups
  const files = fs
    .readdirSync(BACKUPS_DIR)
    .filter((f) => f.startsWith('vault-') && f.endsWith('.enc'))
    .sort()
    .reverse();
  for (const old of files.slice(10)) {
    try {
      fs.unlinkSync(path.join(BACKUPS_DIR, old));
    } catch {
      // Ignore cleanup errors
    }
  }
}

const SAFE_BACKUP_NAME = /^vault-[A-Za-z0-9_-]+\.enc$/;

function listBackups() {
  if (!fs.existsSync(BACKUPS_DIR)) return { backups: [], totalSizeBytes: 0 };
  const files = fs
    .readdirSync(BACKUPS_DIR)
    .filter((f) => SAFE_BACKUP_NAME.test(f))
    .sort()
    .reverse();

  let totalSizeBytes = 0;
  const backups = [];
  for (const filename of files) {
    const fullPath = path.join(BACKUPS_DIR, filename);
    try {
      const st = fs.statSync(fullPath);
      totalSizeBytes += st.size;
      let itemCount = null;
      try {
        const parsed = decryptJSON(fs.readFileSync(fullPath), masterKey);
        if (Array.isArray(parsed.items)) itemCount = parsed.items.length;
      } catch {
        itemCount = null;
      }
      backups.push({
        filename,
        sizeBytes: st.size,
        createdAt: st.mtime.toISOString(),
        itemCount,
      });
    } catch {
      // Ignore unreadable entries
    }
  }
  return { backups, totalSizeBytes };
}

function getClientIp(req) {
  const xff = req.headers['x-forwarded-for'];
  if (typeof xff === 'string' && xff.trim()) {
    return xff.split(',')[0].trim();
  }
  return req.socket?.remoteAddress || 'unknown';
}

function isRateLimited(ip) {
  const now = Date.now();
  const entry = loginAttempts.get(ip);
  if (!entry) return false;
  if (now > entry.resetAt) {
    loginAttempts.delete(ip);
    return false;
  }
  return entry.count >= RATE_MAX_ATTEMPTS;
}

function recordFailedAttempt(ip) {
  const now = Date.now();
  const entry = loginAttempts.get(ip);
  if (!entry || now > entry.resetAt) {
    loginAttempts.set(ip, { count: 1, resetAt: now + RATE_WINDOW_MS });
  } else {
    entry.count += 1;
  }
}

function clearAttempts(ip) {
  loginAttempts.delete(ip);
}

function parseCookies(req) {
  const header = req.headers.cookie;
  const result = {};
  if (!header) return result;
  for (const part of header.split(';')) {
    const idx = part.indexOf('=');
    if (idx === -1) continue;
    const key = part.slice(0, idx).trim();
    const val = part.slice(idx + 1).trim();
    try {
      result[key] = decodeURIComponent(val);
    } catch {
      result[key] = val;
    }
  }
  return result;
}

function getSession(req) {
  const cookies = parseCookies(req);
  const token = cookies[SESSION_COOKIE];
  if (!token) return null;
  const sess = sessions.get(token);
  if (!sess) return null;
  if (Date.now() > sess.expiresAt) {
    sessions.delete(token);
    return null;
  }
  return { token, ...sess };
}

function buildSessionCookie(req, token, maxAgeSeconds) {
  const parts = [
    `${SESSION_COOKIE}=${encodeURIComponent(token)}`,
    'HttpOnly',
    'Path=/',
    'SameSite=Lax',
    `Max-Age=${maxAgeSeconds}`,
  ];
  if (req.headers['x-forwarded-proto'] === 'https') {
    parts.push('Secure');
  }
  return parts.join('; ');
}

function createSession(req, username) {
  const token = crypto.randomBytes(32).toString('hex');
  sessions.set(token, {
    username,
    expiresAt: Date.now() + SESSION_TTL_MS,
  });
  return {
    token,
    cookie: buildSessionCookie(req, token, Math.floor(SESSION_TTL_MS / 1000)),
  };
}

function setSecurityHeaders(res, isApi) {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'SAMEORIGIN');
  res.setHeader('Referrer-Policy', 'no-referrer');
  if (isApi) {
    res.setHeader('Cache-Control', 'no-store');
  }
}

function sendJSON(res, status, data, extraHeaders) {
  setSecurityHeaders(res, true);
  const body = JSON.stringify(data);
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Content-Length': Buffer.byteLength(body),
    ...(extraHeaders || {}),
  });
  res.end(body);
}

function readJSONBody(req, maxBytes = 1024 * 1024) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let total = 0;
    req.on('data', (chunk) => {
      total += chunk.length;
      if (total > maxBytes) {
        reject(Object.assign(new Error('Payload too large'), { status: 413 }));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => {
      try {
        const raw = Buffer.concat(chunks).toString('utf8');
        resolve(raw.trim() ? JSON.parse(raw) : {});
      } catch {
        reject(Object.assign(new Error('Invalid JSON'), { status: 400 }));
      }
    });
    req.on('error', (err) => reject(err));
  });
}

function normalizeUrlForMatch(rawUrl) {
  const s = String(rawUrl || '').trim().toLowerCase();
  if (!s) return '';
  try {
    const withProto = /^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(s) ? s : `https://${s}`;
    const u = new URL(withProto);
    const host = (u.hostname || '').replace(/^www\./, '');
    const pathname = u.pathname === '/' ? '' : u.pathname.replace(/\/+$/, '');
    return `${host}${pathname}`;
  } catch {
    return s.replace(/^https?:\/\/(www\.)?/, '').replace(/\/+$/, '');
  }
}

function sanitizeCustomFields(raw) {
  if (!Array.isArray(raw)) return [];
  const out = [];
  for (const f of raw) {
    if (!f || typeof f !== 'object') continue;
    const label = String(f.label || '').trim().slice(0, 80);
    const value = String(f.value ?? '').slice(0, 4000);
    if (!label && !value) continue;
    out.push({
      label: label || 'Campo',
      value,
      secret: Boolean(f.secret),
    });
  }
  return out;
}

function sanitizeAdditionalAccounts(raw) {
  if (!Array.isArray(raw)) return [];
  const out = [];
  for (const acc of raw) {
    if (!acc || typeof acc !== 'object') continue;
    const label = String(acc.label || '').trim().slice(0, 80);
    const username = String(acc.username || '').trim().slice(0, 320);
    const password = String(acc.password ?? '').slice(0, 2000);
    if (!label && !username && !password) continue;
    out.push({ label, username, password });
  }
  return out;
}

function sanitizeItemInput(body, existing) {
  const rawType = body.type !== undefined ? String(body.type) : existing?.type || 'login';
  const type = rawType === 'note' ? 'note' : 'login';
  const title = String(body.title ?? existing?.title ?? '').trim().slice(0, 160);
  const tag = String(body.tag ?? existing?.tag ?? '').trim().slice(0, 60);
  const favorite = body.favorite !== undefined ? Boolean(body.favorite) : Boolean(existing?.favorite);
  const notes = String(body.notes ?? existing?.notes ?? '').slice(0, 64000);

  if (type === 'note') {
    const hideContent =
      body.hideContent !== undefined ? Boolean(body.hideContent) : Boolean(existing?.hideContent);
    if (!title && !notes.trim()) {
      throw Object.assign(new Error('Preencha pelo menos um título ou o conteúdo do texto.'), {
        status: 400,
      });
    }
    return {
      type: 'note',
      title: title || 'Nota sem título',
      url: '',
      username: '',
      password: '',
      notes,
      hideContent,
      tag,
      favorite,
      customFields: [],
      additionalAccounts: [],
    };
  }

  const url = String(body.url ?? existing?.url ?? '').trim().slice(0, 1000);
  const username = String(body.username ?? existing?.username ?? '').trim().slice(0, 320);
  const password = String(body.password ?? existing?.password ?? '').slice(0, 2000);
  const customFields =
    body.customFields !== undefined
      ? sanitizeCustomFields(body.customFields)
      : sanitizeCustomFields(existing?.customFields || []);
  const additionalAccounts =
    body.additionalAccounts !== undefined
      ? sanitizeAdditionalAccounts(body.additionalAccounts)
      : sanitizeAdditionalAccounts(existing?.additionalAccounts || []);

  if (!title && !url && !username && !password && additionalAccounts.length === 0) {
    throw Object.assign(new Error('Preencha pelo menos título, site ou usuário.'), { status: 400 });
  }

  return {
    type: 'login',
    title: title || normalizeUrlForMatch(url) || username || additionalAccounts[0]?.username || 'Sem título',
    url,
    username,
    password,
    notes: notes.trim(),
    hideContent: false,
    tag,
    favorite,
    customFields,
    additionalAccounts,
  };
}

function isWeakPassword(pw) {
  if (!pw) return true;
  if (pw.length < 10) return true;
  let categories = 0;
  if (/[a-z]/.test(pw)) categories++;
  if (/[A-Z]/.test(pw)) categories++;
  if (/[0-9]/.test(pw)) categories++;
  if (/[^a-zA-Z0-9]/.test(pw)) categories++;
  return categories < 3 && pw.length < 14;
}

function normalizeHostForDuplicate(rawUrl, fallbackTitle) {
  const s = String(rawUrl || '').trim().toLowerCase();
  if (s) {
    try {
      const withProto = /^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(s) ? s : `https://${s}`;
      const u = new URL(withProto);
      const host = (u.hostname || '').replace(/^(www|m)\./, '');
      if (host) return host;
    } catch {
      const clean = s.replace(/^https?:\/\/(www\.|m\.)?/, '').split('/')[0];
      if (clean) return clean;
    }
  }
  return `title:${String(fallbackTitle || '').trim().toLowerCase()}`;
}

function scoreItemCompleteness(item) {
  let score = 0;
  if (item.favorite) score += 10;
  if (item.tag) score += 4;
  if (item.notes) score += 3;
  if (Array.isArray(item.customFields) && item.customFields.length > 0) score += 3;
  if (item.url) score += 2;
  if (item.title && !item.title.includes('.')) score += 1;
  return score;
}

function analyzeDuplicates(items) {
  const exactMap = new Map();
  const accountMap = new Map();

  for (const item of items) {
    if (item.type === 'note') continue;
    const hostKey = normalizeHostForDuplicate(item.url, item.title);
    const rootKey = extractRootDomain(hostKey);
    const userKey = (item.username || '').trim().toLowerCase();
    const passKey = item.password || '';

    // Exact verified duplicate: same root domain + same username + same password
    const exactKey = `${rootKey}|${userKey}|${passKey}`;
    if (!exactMap.has(exactKey)) exactMap.set(exactKey, []);
    exactMap.get(exactKey).push(item);

    // Account grouping for conflict detection (different passwords for same host + user)
    if (userKey) {
      const accKey = `${hostKey}|${userKey}`;
      if (!accountMap.has(accKey)) accountMap.set(accKey, []);
      accountMap.get(accKey).push(item);
    }
  }

  const exactGroups = [];
  let exactDuplicateCount = 0;

  for (const [, group] of exactMap.entries()) {
    if (group.length < 2) continue;
    const sorted = [...group].sort((a, b) => {
      const diff = scoreItemCompleteness(b) - scoreItemCompleteness(a);
      if (diff !== 0) return diff;
      return (b.updatedAt || '').localeCompare(a.updatedAt || '');
    });
    const keep = sorted[0];
    const remove = sorted.slice(1);
    exactDuplicateCount += remove.length;
    exactGroups.push({
      host: normalizeHostForDuplicate(keep.url, keep.title).replace(/^title:/, ''),
      username: keep.username || '',
      keep,
      remove,
    });
  }

  exactGroups.sort((a, b) => b.remove.length - a.remove.length || a.host.localeCompare(b.host));

  const sameAccountGroups = [];
  for (const [, group] of accountMap.entries()) {
    if (group.length < 2) continue;
    const uniquePasswords = new Set(group.map((i) => i.password || ''));
    if (uniquePasswords.size < 2) continue;
    const sorted = [...group].sort((a, b) => (b.updatedAt || '').localeCompare(a.updatedAt || ''));
    sameAccountGroups.push({
      host: normalizeHostForDuplicate(sorted[0].url, sorted[0].title).replace(/^title:/, ''),
      username: sorted[0].username || '',
      items: sorted,
    });
  }

  sameAccountGroups.sort((a, b) => a.host.localeCompare(b.host));

  return {
    exactGroups,
    exactDuplicateCount,
    sameAccountGroups,
    sameAccountConflictCount: sameAccountGroups.length,
  };
}

const AUTO_TAG_RULES = [
  {
    tag: 'Bancos',
    patterns: [
      'nubank', 'bancointer', 'inter.co', 'itau', 'bradesco', 'santander', 'bb.com.br',
      'caixa.gov', 'c6bank', 'mercadopago', 'picpay', 'paypal', 'wise.com', 'nomad',
      'btgpactual', 'xp.com.br', 'rico.com.vc', 'binance', 'coinbase', 'stripe',
      'serasa', 'pagbank', 'pagseguro', 'sicredi', 'sicoob', 'neon.com', 'willbank',
      'b3.com.br', 'nuinvest', 'avenue.us', 'stone.com',
    ],
  },
  {
    tag: 'Jogos',
    patterns: [
      'steampowered', 'steamcommunity', 'epicgames', 'roblox', 'riotgames',
      'leagueoflegends', 'valorant', 'xbox', 'playstation', 'nintendo', 'ea.com',
      'ubisoft', 'battle.net', 'blizzard', 'minecraft', 'mojang', 'rockstargames',
      'gog.com', 'itch.io', 'curseforge', 'hoyoverse', 'faceit', 'gamersclub',
      'twitch.tv', 'nexusmods', 'modrinth', 'steamdb', 'nuuvem',
    ],
  },
  {
    tag: 'Redes Sociais',
    patterns: [
      'instagram', 'facebook', 'twitter', 'x.com', 'tiktok', 'reddit', 'discord',
      'linkedin', 'pinterest', 'snapchat', 'threads.net', 'bsky.app', 'telegram',
      'whatsapp', 'tumblr',
    ],
  },
  {
    tag: 'Streaming',
    patterns: [
      'netflix', 'spotify', 'youtube', 'disneyplus', 'max.com', 'hbomax',
      'primevideo', 'crunchyroll', 'globoplay', 'deezer', 'soundcloud',
      'paramountplus', 'starplus', 'mubi', 'letterboxd', 'tv.apple', 'music.apple',
    ],
  },
  {
    tag: 'Compras',
    patterns: [
      'mercadolivre', 'mercadolibre', 'amazon.', 'shopee', 'aliexpress', 'shein',
      'magazineluiza', 'magalu', 'kabum', 'pichau', 'terabyteshop', 'americanas',
      'casasbahia', 'nike.com', 'adidas', 'ifood', 'rappi', 'uber.com', 'olx.com',
      'enjoei', 'ebay', 'etsy', 'temu', 'netshoes', 'centauro',
    ],
  },
  {
    tag: 'IA',
    patterns: [
      'openai', 'chatgpt', 'anthropic', 'claude.ai', 'gemini.google', 'aistudio',
      'huggingface', 'perplexity', 'midjourney', 'cursor.com', 'cursor.sh',
      'elevenlabs', 'replicate', 'groq.com', 'openrouter', 'deepseek', 'civitai',
    ],
  },
  {
    tag: 'Dev & Tech',
    patterns: [
      'github', 'gitlab', 'bitbucket', 'vercel', 'netlify', 'cloudflare', 'aws.amazon',
      'azure', 'digitalocean', 'heroku', 'docker', 'npmjs', 'pypi', 'stackoverflow',
      'figma', 'notion', 'linear.app', 'atlassian', 'jira', 'supabase', 'firebase',
      'mongodb', 'render.com', 'railway', 'tailscale', 'hostinger', 'godaddy',
      'namecheap', 'registro.br', 'adobe', 'canva', 'dropbox', 'mega.nz',
    ],
  },
  {
    tag: 'E-mail & Contas',
    patterns: [
      'accounts.google', 'mail.google', 'gmail', 'outlook', 'live.com', 'hotmail',
      'microsoft.com', 'appleid.apple', 'icloud.com', 'yahoo', 'proton.me',
      'protonmail', 'tuta.com', 'zoho', 'fastmail', 'uol.com.br', 'bol.com.br',
    ],
  },
  {
    tag: 'Governo & Estudos',
    patterns: [
      '.gov.br', 'gov.br', 'moodle', 'unip', 'usp.br', 'unicamp', 'estacio',
      'anhanguera', 'alura', 'udemy', 'coursera', 'duolingo', 'hotmart',
      'kiwify', 'eduzz', 'detran', 'inep', 'instructure', 'classroom.google',
    ],
  },
  {
    tag: 'Servidor',
    patterns: [
      '192.168.', '10.0.', '100.', 'localhost', 'zimaos', 'casaos', 'proxmox',
      'portainer', 'adguard', 'pihole', 'plex.tv', 'jellyfin', 'tplink',
      'mikrotik', 'unifi',
    ],
  },
];

function suggestTagForItem(item) {
  const haystack = `${item.url || ''} ${item.title || ''}`.toLowerCase();
  for (const rule of AUTO_TAG_RULES) {
    if (rule.patterns.some((p) => haystack.includes(p))) {
      return rule.tag;
    }
  }
  return '';
}

function computeStats(items) {
  const tagCounts = new Map();
  const pwCounts = new Map();
  let favorites = 0;
  let weakCount = 0;
  let untaggedCount = 0;
  let notesCount = 0;

  const collectPasswords = (item) => {
    if (item.type === 'note') return [];
    const pws = [];
    if (item.password) pws.push(item.password);
    if (Array.isArray(item.additionalAccounts)) {
      for (const acc of item.additionalAccounts) {
        if (acc && acc.password) pws.push(acc.password);
      }
    }
    return pws;
  };

  for (const item of items) {
    if (item.favorite) favorites++;
    if (item.type === 'note') notesCount++;
    if (item.tag) {
      tagCounts.set(item.tag, (tagCounts.get(item.tag) || 0) + 1);
    } else {
      untaggedCount++;
    }
    const pws = collectPasswords(item);
    let hasWeak = false;
    for (const pw of pws) {
      pwCounts.set(pw, (pwCounts.get(pw) || 0) + 1);
      if (isWeakPassword(pw)) hasWeak = true;
    }
    if (hasWeak) weakCount++;
  }

  let duplicatePasswordCount = 0;
  for (const item of items) {
    const pws = collectPasswords(item);
    if (pws.some((pw) => (pwCounts.get(pw) || 0) > 1)) {
      duplicatePasswordCount++;
    }
  }

  const dupAnalysis = analyzeDuplicates(items);

  const tags = Array.from(tagCounts.entries())
    .sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]))
    .map(([name, count]) => ({ name, count }));

  return {
    total: items.length,
    favorites,
    notesCount,
    tags,
    untaggedCount,
    weakCount,
    duplicatePasswordCount,
    exactDuplicateCount: dupAnalysis.exactDuplicateCount,
    sameAccountConflictCount: dupAnalysis.sameAccountConflictCount,
  };
}

const MULTI_PART_TLDS = new Set([
  'com.br', 'org.br', 'net.br', 'gov.br', 'edu.br', 'art.br', 'adv.br',
  'co.uk', 'org.uk', 'ac.uk', 'com.au', 'co.jp', 'com.mx', 'com.ar', 'com.pt',
]);

function extractRootDomain(host) {
  if (!host || host.startsWith('title:') || host === 'localhost') return host;
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(host)) return host;
  const parts = host.split('.').filter(Boolean);
  if (parts.length <= 2) return host;
  const lastTwo = parts.slice(-2).join('.');
  if (MULTI_PART_TLDS.has(lastTwo) && parts.length >= 3) {
    return parts.slice(-3).join('.');
  }
  return lastTwo;
}

function buildDuplicateIndexes(items) {
  const byHostUser = new Map();
  const byRootUserPass = new Map();

  const add = (item) => {
    const host = normalizeHostForDuplicate(item.url, item.title);
    const root = extractRootDomain(host);
    const user = (item.username || '').trim().toLowerCase();
    const pass = item.password || '';

    const hostKey = `${host}|${user}`;
    if (!byHostUser.has(hostKey)) byHostUser.set(hostKey, []);
    byHostUser.get(hostKey).push(item);

    const exactRootKey = `${root}|${user}|${pass}`;
    if (!byRootUserPass.has(exactRootKey)) byRootUserPass.set(exactRootKey, []);
    byRootUserPass.get(exactRootKey).push(item);
  };

  for (const item of items) add(item);
  return { byHostUser, byRootUserPass, add };
}

function classifyImportItems(parsedItems, existingItems) {
  const vaultIdx = buildDuplicateIndexes(existingItems);
  const csvIdx = buildDuplicateIndexes([]);

  let newCount = 0;
  let exactDuplicates = 0;
  let vaultDuplicates = 0;
  let csvDuplicates = 0;
  let updateCandidates = 0;

  const annotated = parsedItems.map((entry) => {
    const host = normalizeHostForDuplicate(entry.url, entry.title);
    const root = extractRootDomain(host);
    const user = (entry.username || '').trim().toLowerCase();
    const pass = entry.password || '';

    const hostKey = `${host}|${user}`;
    const exactRootKey = `${root}|${user}|${pass}`;

    let status = 'new';
    let dupReason = null;
    let matchId = null;
    let existingSource = null;

    const vaultExact = vaultIdx.byRootUserPass.get(exactRootKey) || [];
    const vaultHostMatches = vaultIdx.byHostUser.get(hostKey) || [];
    const csvExact = csvIdx.byRootUserPass.get(exactRootKey) || [];

    if (vaultExact.length > 0) {
      status = 'duplicate';
      dupReason = 'vault';
      matchId = vaultExact[0].id;
      existingSource = vaultExact[0].source || null;
      exactDuplicates++;
      vaultDuplicates++;
    } else if (csvExact.length > 0) {
      status = 'duplicate';
      dupReason = 'csv';
      exactDuplicates++;
      csvDuplicates++;
    } else if (vaultHostMatches.length > 0) {
      status = 'update';
      dupReason = 'vault';
      matchId = vaultHostMatches[0].id;
      existingSource = vaultHostMatches[0].source || null;
      updateCandidates++;
    } else {
      newCount++;
    }

    csvIdx.add(entry);

    return {
      ...entry,
      _status: status,
      _dupReason: dupReason,
      _matchId: matchId,
      _existingSource: existingSource,
    };
  });

  return {
    annotated,
    newCount,
    exactDuplicates,
    vaultDuplicates,
    csvDuplicates,
    updateCandidates,
  };
}

const MIME_TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.svg': 'image/svg+xml; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
};

function serveStatic(req, res, pathname) {
  const safePath = pathname === '/' ? '/index.html' : pathname;
  const rel = safePath.replace(/^\/+/, '');
  if (!['index.html', 'styles.css', 'app.js', 'icon.svg'].includes(rel)) {
    sendJSON(res, 404, { error: 'Not found' });
    return;
  }

  const filePath = path.join(PUBLIC_DIR, rel);
  if (!fs.existsSync(filePath)) {
    sendJSON(res, 404, { error: 'File not found' });
    return;
  }

  const ext = path.extname(filePath);
  const content = fs.readFileSync(filePath);
  setSecurityHeaders(res, false);
  const headers = {
    'Content-Type': MIME_TYPES[ext] || 'application/octet-stream',
    'Content-Length': content.length,
    'Cache-Control': 'no-cache',
  };
  if (rel === 'icon.svg') {
    headers['Access-Control-Allow-Origin'] = '*';
  }
  res.writeHead(200, headers);
  res.end(content);
}

async function handleRequest(req, res) {
  const reqUrl = new URL(req.url || '/', `http://${req.headers.host || 'localhost'}`);
  const pathname = reqUrl.pathname;
  const method = (req.method || 'GET').toUpperCase();

  // Public static routes
  if (method === 'GET' && !pathname.startsWith('/api/')) {
    serveStatic(req, res, pathname);
    return;
  }

  // Health check
  if (method === 'GET' && pathname === '/api/health') {
    sendJSON(res, 200, { ok: true, app: 'noir-vault' });
    return;
  }

  // Auth status
  if (method === 'GET' && pathname === '/api/auth/status') {
    const setupRequired = !authData;
    const sess = setupRequired ? null : getSession(req);
    sendJSON(res, 200, {
      setupRequired,
      authenticated: Boolean(sess),
      username: sess ? sess.username : null,
    });
    return;
  }

  // First-time setup (only allowed before any user exists)
  if (method === 'POST' && pathname === '/api/auth/setup') {
    if (authData) {
      sendJSON(res, 409, { error: 'O acesso inicial já foi configurado.' });
      return;
    }
    const body = await readJSONBody(req);
    const username = String(body.username || '').trim();
    const password = String(body.password || '');
    const confirmPassword =
      body.confirmPassword !== undefined ? String(body.confirmPassword) : password;

    if (!username || username.length < 2) {
      sendJSON(res, 400, { error: 'Informe um usuário com pelo menos 2 caracteres.' });
      return;
    }
    if (!password || password.length < 4) {
      sendJSON(res, 400, { error: 'A senha precisa ter pelo menos 4 caracteres.' });
      return;
    }
    if (password !== confirmPassword) {
      sendJSON(res, 400, { error: 'As senhas não coincidem.' });
      return;
    }

    const initial = {
      username,
      passwordHash: hashPassword(password),
      updatedAt: new Date().toISOString(),
    };
    saveAuth(initial);
    const { cookie } = createSession(req, initial.username);
    sendJSON(
      res,
      201,
      { ok: true, username: initial.username },
      { 'Set-Cookie': cookie }
    );
    return;
  }

  // Login
  if (method === 'POST' && pathname === '/api/auth/login') {
    if (!authData) {
      sendJSON(res, 409, { error: 'Crie o usuário e a senha iniciais primeiro.' });
      return;
    }
    const ip = getClientIp(req);
    if (isRateLimited(ip)) {
      sendJSON(res, 429, { error: 'Muitas tentativas. Aguarde alguns minutos.' });
      return;
    }

    const body = await readJSONBody(req);
    const username = String(body.username || '').trim();
    const password = String(body.password || '');

    const userOk =
      username.length === authData.username.length &&
      crypto.timingSafeEqual(Buffer.from(username), Buffer.from(authData.username));
    const passOk = verifyPassword(password, authData.passwordHash);

    if (!userOk || !passOk) {
      recordFailedAttempt(ip);
      sendJSON(res, 401, { error: 'Usuário ou senha inválidos.' });
      return;
    }

    clearAttempts(ip);
    const { cookie } = createSession(req, authData.username);
    sendJSON(
      res,
      200,
      { ok: true, username: authData.username },
      { 'Set-Cookie': cookie }
    );
    return;
  }

  // Logout
  if (method === 'POST' && pathname === '/api/auth/logout') {
    const sess = getSession(req);
    if (sess) sessions.delete(sess.token);
    sendJSON(
      res,
      200,
      { ok: true },
      { 'Set-Cookie': buildSessionCookie(req, '', 0) }
    );
    return;
  }

  // Authenticated routes below
  const session = getSession(req);
  if (!session) {
    sendJSON(res, 401, { error: 'Não autenticado.' });
    return;
  }

  // Update credentials
  if (method === 'POST' && pathname === '/api/auth/credentials') {
    const body = await readJSONBody(req);
    const currentPassword = String(body.currentPassword || '');
    const newUsername = String(body.newUsername || '').trim();
    const newPassword = String(body.newPassword || '');

    if (!verifyPassword(currentPassword, authData.passwordHash)) {
      sendJSON(res, 403, { error: 'Senha atual incorreta.' });
      return;
    }
    if (!newUsername || newUsername.length < 2) {
      sendJSON(res, 400, { error: 'Informe um usuário válido.' });
      return;
    }
    if (newPassword && newPassword.length < 4) {
      sendJSON(res, 400, { error: 'A nova senha precisa ter pelo menos 4 caracteres.' });
      return;
    }

    const updatedAuth = {
      username: newUsername,
      passwordHash: newPassword ? hashPassword(newPassword) : authData.passwordHash,
      updatedAt: new Date().toISOString(),
    };
    saveAuth(updatedAuth);

    // Rotate current session and drop older sessions
    sessions.clear();
    const { cookie } = createSession(req, updatedAuth.username);
    sendJSON(
      res,
      200,
      { ok: true, username: updatedAuth.username },
      { 'Set-Cookie': cookie }
    );
    return;
  }

  // List items
  if (method === 'GET' && pathname === '/api/items') {
    const items = [...vaultData.items].sort((a, b) => {
      if (Boolean(a.favorite) !== Boolean(b.favorite)) return a.favorite ? -1 : 1;
      return (b.updatedAt || '').localeCompare(a.updatedAt || '');
    });
    sendJSON(res, 200, {
      items,
      stats: computeStats(vaultData.items),
    });
    return;
  }

  // Create item
  if (method === 'POST' && pathname === '/api/items') {
    const body = await readJSONBody(req);
    const clean = sanitizeItemInput(body, null);
    const now = new Date().toISOString();
    const item = {
      id: crypto.randomUUID(),
      ...clean,
      source: 'manual',
      createdAt: now,
      updatedAt: now,
    };
    vaultData.items.push(item);
    saveVault();
    sendJSON(res, 201, { item, stats: computeStats(vaultData.items) });
    return;
  }

  // Bulk item operations (tag, favorite, unfavorite, delete)
  if (method === 'POST' && pathname === '/api/items/bulk') {
    const body = await readJSONBody(req);
    const ids = Array.isArray(body.ids) ? body.ids.map(String) : [];
    const action = String(body.action || '');
    if (ids.length === 0) {
      sendJSON(res, 400, { error: 'Nenhum item selecionado.' });
      return;
    }
    const idSet = new Set(ids);
    const now = new Date().toISOString();
    let affected = 0;

    if (action === 'delete') {
      backupVault();
      const before = vaultData.items.length;
      vaultData.items = vaultData.items.filter((i) => !idSet.has(i.id));
      affected = before - vaultData.items.length;
    } else if (action === 'set_tag') {
      const nextTag = String(body.tag || '').trim().slice(0, 60);
      if (ids.length >= 5) backupVault();
      for (const item of vaultData.items) {
        if (idSet.has(item.id)) {
          item.tag = nextTag;
          item.updatedAt = now;
          affected++;
        }
      }
    } else if (action === 'favorite' || action === 'unfavorite') {
      const favVal = action === 'favorite';
      for (const item of vaultData.items) {
        if (idSet.has(item.id)) {
          item.favorite = favVal;
          item.updatedAt = now;
          affected++;
        }
      }
    } else {
      sendJSON(res, 400, { error: 'Ação em lote inválida.' });
      return;
    }

    if (affected > 0) saveVault();
    sendJSON(res, 200, {
      ok: true,
      affected,
      total: vaultData.items.length,
      stats: computeStats(vaultData.items),
    });
    return;
  }

  // Verified duplicates scan
  if (method === 'GET' && pathname === '/api/duplicates') {
    const analysis = analyzeDuplicates(vaultData.items);
    sendJSON(res, 200, analysis);
    return;
  }

  // Remove selected duplicate items (always creates automatic backup first)
  if (method === 'POST' && pathname === '/api/duplicates/remove') {
    const body = await readJSONBody(req);
    const ids = Array.isArray(body.ids) ? body.ids.map(String) : [];
    if (ids.length === 0) {
      sendJSON(res, 400, { error: 'Nenhum item selecionado para remoção.' });
      return;
    }
    backupVault();
    const idSet = new Set(ids);
    const before = vaultData.items.length;
    vaultData.items = vaultData.items.filter((i) => !idSet.has(i.id));
    const removed = before - vaultData.items.length;
    if (removed > 0) saveVault();
    sendJSON(res, 200, {
      ok: true,
      removed,
      total: vaultData.items.length,
      stats: computeStats(vaultData.items),
    });
    return;
  }

  // Rename or clear a tag across all items
  if (method === 'POST' && pathname === '/api/tags/rename') {
    const body = await readJSONBody(req);
    const fromTag = String(body.fromTag || '').trim();
    const toTag = String(body.toTag || '').trim().slice(0, 60);
    if (!fromTag) {
      sendJSON(res, 400, { error: 'Informe a tag de origem.' });
      return;
    }
    const now = new Date().toISOString();
    let affected = 0;
    for (const item of vaultData.items) {
      if ((item.tag || '') === fromTag) {
        item.tag = toTag;
        item.updatedAt = now;
        affected++;
      }
    }
    if (affected > 0) saveVault();
    sendJSON(res, 200, {
      ok: true,
      affected,
      stats: computeStats(vaultData.items),
    });
    return;
  }

  // Auto-categorize items by domain/title (preview or apply)
  if (method === 'POST' && pathname === '/api/tags/auto-categorize') {
    const body = await readJSONBody(req);
    const apply = Boolean(body.apply);
    const overwrite = Boolean(body.overwrite);
    const suggestions = [];

    for (const item of vaultData.items) {
      if (!overwrite && item.tag) continue;
      const suggested = suggestTagForItem(item);
      if (suggested && suggested !== item.tag) {
        suggestions.push({
          id: item.id,
          title: item.title,
          url: item.url,
          currentTag: item.tag || '',
          suggestedTag: suggested,
        });
      }
    }

    if (apply && suggestions.length > 0) {
      backupVault();
      const map = new Map(suggestions.map((s) => [s.id, s.suggestedTag]));
      const now = new Date().toISOString();
      for (const item of vaultData.items) {
        if (map.has(item.id)) {
          item.tag = map.get(item.id);
          item.updatedAt = now;
        }
      }
      saveVault();
    }

    sendJSON(res, 200, {
      ok: true,
      applied: apply,
      count: suggestions.length,
      suggestions: suggestions.slice(0, 150),
      stats: computeStats(vaultData.items),
    });
    return;
  }

  // Item-specific routes (/api/items/:id or /api/items/:id/favorite)
  const itemMatch = pathname.match(/^\/api\/items\/([^/]+)(\/favorite)?$/);
  if (itemMatch) {
    const id = decodeURIComponent(itemMatch[1]);
    const isFavToggle = Boolean(itemMatch[2]);
    const idx = vaultData.items.findIndex((i) => i.id === id);

    if (idx === -1) {
      sendJSON(res, 404, { error: 'Item não encontrado.' });
      return;
    }

    if (method === 'PATCH' && isFavToggle) {
      vaultData.items[idx].favorite = !vaultData.items[idx].favorite;
      vaultData.items[idx].updatedAt = new Date().toISOString();
      saveVault();
      sendJSON(res, 200, {
        item: vaultData.items[idx],
        stats: computeStats(vaultData.items),
      });
      return;
    }

    if (method === 'PUT' && !isFavToggle) {
      const body = await readJSONBody(req);
      const existing = vaultData.items[idx];
      const clean = sanitizeItemInput(body, existing);
      const updated = {
        ...existing,
        ...clean,
        updatedAt: new Date().toISOString(),
      };
      vaultData.items[idx] = updated;
      saveVault();
      sendJSON(res, 200, { item: updated, stats: computeStats(vaultData.items) });
      return;
    }

    if (method === 'DELETE' && !isFavToggle) {
      vaultData.items.splice(idx, 1);
      saveVault();
      sendJSON(res, 200, { ok: true, stats: computeStats(vaultData.items) });
      return;
    }
  }

  // Import preview
  if (method === 'POST' && pathname === '/api/import/preview') {
    const body = await readJSONBody(req, 10 * 1024 * 1024);
    const csvText = String(body.csvText || '');
    if (!csvText.trim()) {
      sendJSON(res, 400, { error: 'Arquivo CSV vazio.' });
      return;
    }
    const parsed = parseBrowserCSV(csvText);
    const classified = classifyImportItems(parsed.items, vaultData.items);
    sendJSON(res, 200, {
      format: parsed.format,
      formatLabel: parsed.formatLabel,
      totalParsed: classified.annotated.length,
      skipped: parsed.skipped,
      newCount: classified.newCount,
      exactDuplicates: classified.exactDuplicates,
      vaultDuplicates: classified.vaultDuplicates,
      csvDuplicates: classified.csvDuplicates,
      updateCandidates: classified.updateCandidates,
      items: classified.annotated,
    });
    return;
  }

  // Import commit
  if (method === 'POST' && pathname === '/api/import/commit') {
    const body = await readJSONBody(req, 10 * 1024 * 1024);
    const incoming = Array.isArray(body.items) ? body.items : [];
    const mode = ['skip_duplicates', 'update_duplicates', 'skip_exact', 'import_all'].includes(
      body.mode
    )
      ? body.mode
      : 'skip_duplicates';

    if (incoming.length === 0) {
      sendJSON(res, 400, { error: 'Nenhum item para importar.' });
      return;
    }

    backupVault();

    const idx = buildDuplicateIndexes(vaultData.items);
    const now = new Date().toISOString();
    let imported = 0;
    let updated = 0;
    let skipped = 0;

    for (const rawEntry of incoming) {
      let clean;
      try {
        clean = sanitizeItemInput(rawEntry, null);
      } catch {
        skipped++;
        continue;
      }

      const source = String(rawEntry.source || 'csv').slice(0, 32);
      const host = normalizeHostForDuplicate(clean.url, clean.title);
      const root = extractRootDomain(host);
      const user = clean.username.toLowerCase();
      const hostKey = `${host}|${user}`;
      const exactRootKey = `${root}|${user}|${clean.password}`;

      const exactMatches = idx.byRootUserPass.get(exactRootKey) || [];
      const hostMatches = idx.byHostUser.get(hostKey) || [];

      if (mode !== 'import_all') {
        if (exactMatches.length > 0) {
          skipped++;
          continue;
        }
        if (hostMatches.length > 0) {
          if (mode === 'skip_duplicates') {
            skipped++;
            continue;
          }
          if (mode === 'update_duplicates') {
            const target = hostMatches[0];
            target.title = clean.title || target.title;
            target.password = clean.password || target.password;
            if (clean.notes) target.notes = clean.notes;
            if (clean.tag) target.tag = clean.tag;
            if (clean.customFields.length > 0) target.customFields = clean.customFields;
            target.source = source;
            target.updatedAt = now;
            idx.add(target);
            updated++;
            continue;
          }
          // mode === 'skip_exact' falls through and imports different password as a separate entry
        }
      }

      const newItem = {
        id: crypto.randomUUID(),
        ...clean,
        source,
        createdAt: now,
        updatedAt: now,
      };
      vaultData.items.push(newItem);
      idx.add(newItem);
      imported++;
    }

    saveVault();
    sendJSON(res, 200, {
      imported,
      updated,
      skipped,
      total: vaultData.items.length,
      stats: computeStats(vaultData.items),
    });
    return;
  }

  // Backup management endpoints
  if (method === 'GET' && pathname === '/api/backups') {
    sendJSON(res, 200, listBackups());
    return;
  }

  if (method === 'POST' && pathname === '/api/backups') {
    if (!fs.existsSync(VAULT_FILE)) saveVault();
    backupVault();
    sendJSON(res, 201, { ok: true, ...listBackups() });
    return;
  }

  if (method === 'DELETE' && pathname === '/api/backups') {
    const { backups } = listBackups();
    let deleted = 0;
    for (const b of backups) {
      try {
        fs.unlinkSync(path.join(BACKUPS_DIR, b.filename));
        deleted++;
      } catch {
        // Ignore individual delete errors
      }
    }
    sendJSON(res, 200, { ok: true, deleted, ...listBackups() });
    return;
  }

  const backupMatch = pathname.match(/^\/api\/backups\/([^/]+)(\/restore)?$/);
  if (backupMatch) {
    const filename = decodeURIComponent(backupMatch[1]);
    const isRestore = Boolean(backupMatch[2]);
    if (!SAFE_BACKUP_NAME.test(filename)) {
      sendJSON(res, 400, { error: 'Nome de backup inválido.' });
      return;
    }
    const targetPath = path.join(BACKUPS_DIR, filename);
    if (!fs.existsSync(targetPath)) {
      sendJSON(res, 404, { error: 'Backup não encontrado.' });
      return;
    }

    if (method === 'DELETE' && !isRestore) {
      fs.unlinkSync(targetPath);
      sendJSON(res, 200, { ok: true, ...listBackups() });
      return;
    }

    if (method === 'POST' && isRestore) {
      let restored;
      try {
        restored = decryptJSON(fs.readFileSync(targetPath), masterKey);
        if (!Array.isArray(restored.items)) {
          throw new Error('Estrutura de backup inválida.');
        }
      } catch {
        sendJSON(res, 400, { error: 'Não foi possível descriptografar este backup.' });
        return;
      }
      backupVault();
      vaultData = {
        version: restored.version || 1,
        updatedAt: new Date().toISOString(),
        items: restored.items,
      };
      saveVault();
      sendJSON(res, 200, {
        ok: true,
        restoredCount: vaultData.items.length,
        stats: computeStats(vaultData.items),
        ...listBackups(),
      });
      return;
    }
  }

  // Export CSV (supports Chrome/Edge/Brave, Firefox, Safari, Bitwarden + optional tag filter)
  if (method === 'GET' && pathname === '/api/export/csv') {
    const rawFmt = (reqUrl.searchParams.get('format') || 'chrome').toLowerCase();
    const format = ['chrome', 'firefox', 'safari', 'bitwarden'].includes(rawFmt)
      ? rawFmt
      : 'chrome';
    const filterTag = reqUrl.searchParams.get('tag') || '';
    const sourceItems = filterTag
      ? vaultData.items.filter((i) => (i.tag || '') === filterTag)
      : vaultData.items;

    const csv = exportToCSV(sourceItems, format);
    const today = new Date().toISOString().slice(0, 10);
    setSecurityHeaders(res, true);
    res.writeHead(200, {
      'Content-Type': 'text/csv; charset=utf-8',
      'Content-Disposition': `attachment; filename="noir-senhas-${format}-${today}.csv"`,
      'Content-Length': Buffer.byteLength(csv, 'utf8'),
    });
    res.end(csv);
    return;
  }

  sendJSON(res, 404, { error: 'Rota não encontrada.' });
}

function startServer() {
  ensureDirs();
  masterKey = ensureMasterKey(DATA_DIR);
  authData = loadOrInitAuth();
  vaultData = loadOrInitVault();

  const server = http.createServer((req, res) => {
    handleRequest(req, res).catch((err) => {
      const status = err && err.status ? err.status : 500;
      const message = status >= 500 ? 'Erro interno do servidor.' : err.message;
      if (!res.headersSent) {
        sendJSON(res, status, { error: message });
      } else {
        res.end();
      }
    });
  });

  server.listen(PORT, HOST, () => {
    console.log(`[noir-vault] listening on http://${HOST}:${PORT} (data: ${DATA_DIR})`);
  });

  const shutdown = () => {
    server.close(() => process.exit(0));
    setTimeout(() => process.exit(0), 2000).unref();
  };
  process.once('SIGTERM', shutdown);
  process.once('SIGINT', shutdown);

  return server;
}

if (require.main === module) {
  startServer();
}

module.exports = { startServer };
