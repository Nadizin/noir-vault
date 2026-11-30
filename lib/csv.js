'use strict';

/**
 * Detects whether the first unquoted line uses ',' or ';' as delimiter.
 */
function detectDelimiter(text) {
  let inQuotes = false;
  let commas = 0;
  let semicolons = 0;
  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    if (ch === '"') {
      if (inQuotes && text[i + 1] === '"') {
        i++;
      } else {
        inQuotes = !inQuotes;
      }
      continue;
    }
    if (!inQuotes && (ch === '\n' || ch === '\r')) {
      break;
    }
    if (!inQuotes) {
      if (ch === ',') commas++;
      else if (ch === ';') semicolons++;
    }
  }
  return semicolons > commas ? ';' : ',';
}

/**
 * RFC 4180 compliant CSV parser supporting UTF-8 BOM, CRLF/LF,
 * auto-detected ',' or ';', quoted multiline values, and escaped quotes ("").
 */
function parseCSVText(rawText) {
  if (typeof rawText !== 'string') return [];
  const text = rawText.replace(/^\uFEFF/, '');
  if (!text.trim()) return [];

  const delimiter = detectDelimiter(text);
  const rows = [];
  let row = [];
  let field = '';
  let inQuotes = false;

  for (let i = 0; i < text.length; i++) {
    const ch = text[i];

    if (inQuotes) {
      if (ch === '"') {
        if (text[i + 1] === '"') {
          field += '"';
          i++;
        } else {
          inQuotes = false;
        }
      } else {
        field += ch;
      }
      continue;
    }

    if (ch === '"') {
      inQuotes = true;
    } else if (ch === delimiter) {
      row.push(field);
      field = '';
    } else if (ch === '\r') {
      if (text[i + 1] === '\n') i++;
      row.push(field);
      rows.push(row);
      row = [];
      field = '';
    } else if (ch === '\n') {
      row.push(field);
      rows.push(row);
      row = [];
      field = '';
    } else {
      field += ch;
    }
  }

  if (field.length > 0 || row.length > 0) {
    row.push(field);
    rows.push(row);
  }

  // Filter completely empty trailing rows
  return rows.filter((r) => r.some((cell) => cell.trim() !== ''));
}

/**
 * Normalizes a header name for fuzzy matching across EN & PT-BR exports.
 */
function normalizeHeader(h) {
  return String(h || '')
    .trim()
    .toLowerCase()
    .normalize('NFD')
    .replace(/[\u0300-\u036f]/g, '')
    .replace(/[\s_-]+/g, '');
}

/**
 * Derives a clean readable title from a URL (essential for Firefox exports).
 */
function deriveTitleFromUrl(rawUrl) {
  const s = String(rawUrl || '').trim();
  if (!s) return 'Sem título';
  try {
    const withProto = /^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(s) ? s : `https://${s}`;
    const u = new URL(withProto);
    let host = (u.hostname || '').replace(/^www\./i, '');
    if (!host) return s;
    const parts = host.split('.');
    if (parts.length >= 2) {
      const base = parts[parts.length - 2];
      // Preserve subdomain when informative (e.g. accounts.google.com)
      if (parts.length > 2 && !['www', 'm', 'app', 'web'].includes(parts[0])) {
        return host;
      }
      return base.charAt(0).toUpperCase() + base.slice(1);
    }
    return host;
  } catch {
    return s.replace(/^https?:\/\//i, '').split('/')[0] || 'Sem título';
  }
}

function detectBrowserFormat(normalizedHeaders) {
  const set = new Set(normalizedHeaders);
  if (set.has('httprealm') || set.has('formactionorigin') || set.has('timepasswordchanged')) {
    return { format: 'firefox', formatLabel: 'Mozilla Firefox' };
  }
  if (set.has('loginuri') && set.has('loginusername') && set.has('loginpassword')) {
    return { format: 'bitwarden', formatLabel: 'Bitwarden' };
  }
  if (set.has('otpauth') && set.has('title') && set.has('url')) {
    return { format: 'safari', formatLabel: 'Safari / Apple' };
  }
  if (set.has('name') && set.has('url') && set.has('username') && set.has('password')) {
    return { format: 'chrome', formatLabel: 'Google Chrome / Edge / Brave' };
  }
  if (set.has('title') && set.has('url') && set.has('username') && set.has('password')) {
    return { format: 'safari', formatLabel: 'Safari / KeePass' };
  }
  return { format: 'generic', formatLabel: 'CSV Genérico' };
}

function findColIndex(normalizedHeaders, candidates) {
  for (const cand of candidates) {
    const idx = normalizedHeaders.indexOf(cand);
    if (idx !== -1) return idx;
  }
  return -1;
}

function parseBitwardenFields(rawFields) {
  const customFields = [];
  if (!rawFields || !rawFields.trim()) return customFields;
  const lines = rawFields.split(/\r?\n/);
  for (const line of lines) {
    const trimmed = line.trim();
    if (!trimmed) continue;
    const sep = trimmed.indexOf(':');
    if (sep > 0) {
      const label = trimmed.slice(0, sep).trim();
      const value = trimmed.slice(sep + 1).trim();
      if (label || value) {
        customFields.push({ label: label || 'Campo', value, secret: false });
      }
    } else {
      customFields.push({ label: 'Campo', value: trimmed, secret: false });
    }
  }
  return customFields;
}

/**
 * Parses a browser password CSV export into normalized NOIR Vault entries.
 */
function parseBrowserCSV(text) {
  const rows = parseCSVText(text);
  if (rows.length === 0) {
    return { format: 'empty', formatLabel: 'Vazio', items: [], skipped: 0 };
  }

  const rawHeaders = rows[0];
  const normHeaders = rawHeaders.map(normalizeHeader);
  const { format, formatLabel } = detectBrowserFormat(normHeaders);

  const idxTitle = findColIndex(normHeaders, [
    'name', 'title', 'titulo', 'nome', 'site', 'service', 'servico', 'app', 'account', 'conta', 'label',
  ]);
  const idxUrl = findColIndex(normHeaders, [
    'url', 'uri', 'website', 'link', 'endereco', 'loginuri', 'origin', 'host', 'domain', 'dominio',
  ]);
  const idxUser = findColIndex(normHeaders, [
    'username', 'user', 'login', 'email', 'usuario', 'loginusername', 'useremail', 'accountname',
  ]);
  const idxPass = findColIndex(normHeaders, [
    'password', 'pass', 'senha', 'loginpassword', 'secret', 'pwd',
  ]);
  const idxNotes = findColIndex(normHeaders, [
    'note', 'notes', 'nota', 'notas', 'obs', 'observacao', 'observacoes', 'comment', 'comments', 'description',
  ]);
  const idxTag = findColIndex(normHeaders, [
    'folder', 'tag', 'tags', 'category', 'categoria', 'grupo', 'group',
  ]);
  const idxOtp = findColIndex(normHeaders, [
    'otpauth', 'totp', 'logintotp', '2fa', 'otp',
  ]);
  const idxFields = findColIndex(normHeaders, ['fields', 'customfields']);

  const items = [];
  let skipped = 0;

  for (let r = 1; r < rows.length; r++) {
    const row = rows[r];
    const get = (idx) => (idx >= 0 && idx < row.length ? String(row[idx] || '').trim() : '');

    const rawTitle = get(idxTitle);
    const url = get(idxUrl);
    const username = get(idxUser);
    const password = idxPass >= 0 && idxPass < row.length ? String(row[idxPass] || '') : '';
    const notes = get(idxNotes);
    const tag = get(idxTag);
    const otp = get(idxOtp);
    const extraRaw = get(idxFields);

    if (!rawTitle && !url && !username && !password) {
      skipped++;
      continue;
    }

    const title = rawTitle || deriveTitleFromUrl(url) || username || 'Sem título';
    const customFields = [];

    if (otp) {
      customFields.push({ label: '2FA / OTP', value: otp, secret: true });
    }
    if (extraRaw) {
      customFields.push(...parseBitwardenFields(extraRaw));
    }

    items.push({
      title,
      url,
      username,
      password,
      notes,
      tag,
      favorite: false,
      customFields,
      source: format,
    });
  }

  return { format, formatLabel, items, skipped };
}

function escapeCSVCell(val) {
  const s = String(val ?? '');
  if (/[",\r\n]/.test(s)) {
    return `"${s.replace(/"/g, '""')}"`;
  }
  return s;
}

function normalizeExportUrl(rawUrl) {
  const s = String(rawUrl || '').trim();
  if (!s) return '';
  if (/^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(s)) return s;
  if (/^[^\s/]+\.[^\s/]+/.test(s) || /^localhost(:\d+)?/i.test(s)) {
    return `https://${s}`;
  }
  return s;
}

function buildCombinedNotes(item, { includeTag = true, excludeOtp = false } = {}) {
  let noteText = item.notes || '';
  const parts = [];
  if (includeTag && item.tag) {
    parts.push(`[Tag: ${item.tag}]`);
  }
  if (Array.isArray(item.customFields) && item.customFields.length > 0) {
    for (const cf of item.customFields) {
      if (!cf || (!cf.label && !cf.value)) continue;
      if (excludeOtp && isOtpField(cf)) continue;
      parts.push(`${cf.label || 'Campo'}: ${cf.value || ''}`);
    }
  }
  if (parts.length > 0) {
    noteText = noteText ? `${noteText}\n${parts.join('\n')}` : parts.join('\n');
  }
  return noteText;
}

function isOtpField(cf) {
  const lbl = String(cf?.label || '').toLowerCase();
  const val = String(cf?.value || '').toLowerCase();
  return lbl.includes('otp') || lbl.includes('2fa') || val.startsWith('otpauth://');
}

function extractOtpValue(item) {
  if (!Array.isArray(item.customFields)) return '';
  const found = item.customFields.find(isOtpField);
  return found ? String(found.value || '').trim() : '';
}

function quoteAlways(val) {
  return `"${String(val ?? '').replace(/"/g, '""')}"`;
}

function expandItemsForExport(items) {
  const expanded = [];
  for (const item of items) {
    if (item.type === 'note') {
      continue;
    }
    expanded.push(item);
    if (Array.isArray(item.additionalAccounts)) {
      item.additionalAccounts.forEach((acc, idx) => {
        if (!acc || (!acc.username && !acc.password)) return;
        const suffix = acc.label ? acc.label : `Conta ${idx + 2}`;
        expanded.push({
          ...item,
          id: item.id ? `${item.id}-${idx + 2}` : '',
          title: item.title ? `${item.title} (${suffix})` : suffix,
          username: acc.username || '',
          password: acc.password || '',
          notes: acc.label ? `[${acc.label}]` : '',
          customFields: [],
        });
      });
    }
  }
  return expanded;
}

/**
 * Exports vault items to browser-ready CSV (clean UTF-8 without BOM for full browser compatibility).
 * Supported formats: 'chrome' (Chrome/Edge/Brave/Opera), 'firefox', 'safari', 'bitwarden'.
 */
function exportToCSV(items, format = 'chrome') {
  const fmt = ['chrome', 'firefox', 'safari', 'bitwarden'].includes(format) ? format : 'chrome';
  const rowsToExport = expandItemsForExport(items, fmt);

  if (fmt === 'firefox') {
    const header = [
      'url', 'username', 'password', 'httpRealm', 'formActionOrigin',
      'guid', 'timeCreated', 'timeLastUsed', 'timePasswordChanged',
    ].map(quoteAlways).join(',');
    const lines = [header];
    for (const item of rowsToExport) {
      const url = normalizeExportUrl(item.url);
      const createdMs = item.createdAt ? Date.parse(item.createdAt) || Date.now() : Date.now();
      const updatedMs = item.updatedAt ? Date.parse(item.updatedAt) || createdMs : createdMs;
      const row = [
        url,
        item.username || '',
        item.password || '',
        '',
        url,
        item.id ? `{${item.id}}` : '',
        String(createdMs),
        String(updatedMs),
        String(updatedMs),
      ].map(quoteAlways).join(',');
      lines.push(row);
    }
    return lines.join('\r\n') + '\r\n';
  }

  if (fmt === 'safari') {
    const header = ['Title', 'URL', 'Username', 'Password', 'Notes', 'OTPAuth'].join(',');
    const lines = [header];
    for (const item of rowsToExport) {
      const row = [
        escapeCSVCell(item.title || ''),
        escapeCSVCell(normalizeExportUrl(item.url)),
        escapeCSVCell(item.username || ''),
        escapeCSVCell(item.password || ''),
        escapeCSVCell(buildCombinedNotes(item, { includeTag: true, excludeOtp: true })),
        escapeCSVCell(extractOtpValue(item)),
      ].join(',');
      lines.push(row);
    }
    return lines.join('\r\n') + '\r\n';
  }

  if (fmt === 'bitwarden') {
    const header = [
      'folder', 'favorite', 'type', 'name', 'notes', 'fields',
      'reprompt', 'login_uri', 'login_username', 'login_password', 'login_totp',
    ].join(',');
    const lines = [header];
    for (const item of rowsToExport) {
      const extraLines = (item.customFields || [])
        .filter((cf) => cf && (cf.label || cf.value) && !isOtpField(cf))
        .map((cf) => `${cf.label || 'Campo'}: ${cf.value || ''}`)
        .join('\n');
      const row = [
        escapeCSVCell(item.tag || ''),
        item.favorite ? '1' : '',
        item.type === 'note' ? 'note' : 'login',
        escapeCSVCell(item.title || ''),
        escapeCSVCell(item.notes || ''),
        escapeCSVCell(extraLines),
        '',
        escapeCSVCell(item.type === 'note' ? '' : normalizeExportUrl(item.url)),
        escapeCSVCell(item.type === 'note' ? '' : item.username || ''),
        escapeCSVCell(item.type === 'note' ? '' : item.password || ''),
        escapeCSVCell(item.type === 'note' ? '' : extractOtpValue(item)),
      ].join(',');
      lines.push(row);
    }
    return lines.join('\r\n') + '\r\n';
  }

  // Default: Chrome / Edge / Brave / Opera / Vivaldi
  const header = ['name', 'url', 'username', 'password', 'note'].join(',');
  const lines = [header];
  for (const item of rowsToExport) {
    const row = [
      escapeCSVCell(item.title || ''),
      escapeCSVCell(normalizeExportUrl(item.url)),
      escapeCSVCell(item.username || ''),
      escapeCSVCell(item.password || ''),
      escapeCSVCell(buildCombinedNotes(item, { includeTag: true, excludeOtp: false })),
    ].join(',');
    lines.push(row);
  }
  return lines.join('\r\n') + '\r\n';
}

module.exports = {
  parseCSVText,
  deriveTitleFromUrl,
  parseBrowserCSV,
  exportToCSV,
};
