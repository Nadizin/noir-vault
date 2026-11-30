'use strict';

(() => {
  const state = {
    authenticated: false,
    username: '',
    items: [],
    stats: {
      total: 0,
      favorites: 0,
      tags: [],
      untaggedCount: 0,
      weakCount: 0,
      duplicatePasswordCount: 0,
      exactDuplicateCount: 0,
      sameAccountConflictCount: 0,
    },
    selectedId: null,
    filter: 'all', // 'all' | 'favorites' | 'untagged' | 'weak' | 'duplicates' | 'tag:<name>'
    sort: 'recent', // 'recent' | 'az' | 'za' | 'tag' | 'oldest'
    search: '',
    selectMode: false,
    bulkSelectedIds: new Set(),
    revealedPasswordIds: new Set(),
    revealedAccountKeys: new Set(),
    revealedNoteIds: new Set(),
    revealedCustomFieldKeys: new Set(),
    importPreview: null,
    orgTab: 'duplicates',
    dupData: null,
    dupCheckedIds: new Set(),
    dupRevealedIds: new Set(),
    autoCatData: null,
  };

  // DOM helpers
  const $ = (id) => document.getElementById(id);

  function escapeHtml(str) {
    return String(str ?? '')
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  }

  function safeHttpUrl(raw) {
    const s = String(raw || '').trim();
    if (!s) return null;
    if (/^https?:\/\//i.test(s)) return s;
    if (/^[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}/.test(s) && !/:/.test(s.split('/')[0])) {
      return `https://${s}`;
    }
    return null;
  }

  let toastTimer = null;
  function showToast(msg, type = 'ok') {
    const el = $('toast');
    el.textContent = msg;
    el.className = `toast toast-${type}`;
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => {
      el.classList.add('hidden');
    }, 2300);
  }

  async function copyToClipboard(text, label = 'Copiado') {
    const str = String(text ?? '');
    if (!str) {
      showToast('Campo vazio', 'err');
      return;
    }
    let copied = false;
    if (window.isSecureContext && navigator.clipboard && navigator.clipboard.writeText) {
      try {
        await navigator.clipboard.writeText(str);
        copied = true;
      } catch {
        copied = false;
      }
    }
    if (!copied) {
      const ta = document.createElement('textarea');
      ta.value = str;
      ta.setAttribute('readonly', '');
      ta.style.position = 'fixed';
      ta.style.top = '-9999px';
      ta.style.left = '-9999px';
      document.body.appendChild(ta);
      ta.focus();
      ta.select();
      try {
        copied = document.execCommand('copy');
      } catch {
        copied = false;
      }
      document.body.removeChild(ta);
    }
    if (copied) {
      showToast(label, 'ok');
    } else {
      showToast('Não foi possível copiar', 'err');
    }
  }

  async function api(url, opts = {}) {
    const res = await fetch(url, {
      credentials: 'same-origin',
      headers: {
        'Content-Type': 'application/json',
        ...(opts.headers || {}),
      },
      ...opts,
    });
    if (res.status === 401 && !url.startsWith('/api/auth/')) {
      setLoggedOut();
      throw new Error('Sessão expirada.');
    }
    const text = await res.text();
    let data = {};
    try {
      data = text ? JSON.parse(text) : {};
    } catch {
      data = {};
    }
    if (!res.ok) {
      throw new Error(data.error || `Erro (${res.status})`);
    }
    return data;
  }

  function getMonogram(title, url) {
    const clean = String(title || url || '?')
      .replace(/^https?:\/\/(www\.)?/i, '')
      .trim();
    const words = clean.split(/[\s._-]+/).filter(Boolean);
    if (words.length >= 2) {
      return (words[0][0] + words[1][0]).toUpperCase();
    }
    return clean.slice(0, 2).toUpperCase() || '?';
  }

  function isWeakPassword(pw) {
    if (!pw) return true;
    if (pw.length < 10) return true;
    let cats = 0;
    if (/[a-z]/.test(pw)) cats++;
    if (/[A-Z]/.test(pw)) cats++;
    if (/[0-9]/.test(pw)) cats++;
    if (/[^a-zA-Z0-9]/.test(pw)) cats++;
    return cats < 3 && pw.length < 14;
  }

  function evaluateStrength(pw) {
    if (!pw) return { label: 'Vazia', pct: 0, color: '#5A5A64' };
    let score = 0;
    if (pw.length >= 8) score++;
    if (pw.length >= 12) score++;
    if (pw.length >= 16) score++;
    if (/[a-z]/.test(pw) && /[A-Z]/.test(pw)) score++;
    if (/[0-9]/.test(pw)) score++;
    if (/[^a-zA-Z0-9]/.test(pw)) score++;

    if (score <= 2 || pw.length < 8) {
      return { label: 'Fraca', pct: 30, color: '#F87171' };
    }
    if (score <= 4) {
      return { label: 'Média', pct: 65, color: '#FBBF24' };
    }
    return { label: 'Forte', pct: 100, color: '#34D399' };
  }

  function formatSourceLabel(src) {
    const map = {
      chrome: 'Chrome / Edge / Brave',
      firefox: 'Mozilla Firefox',
      safari: 'Safari / Apple',
      bitwarden: 'Bitwarden',
      generic: 'CSV',
      csv: 'CSV',
      manual: 'Manual',
    };
    return map[src] || src || 'Manual';
  }

  function formatDate(iso) {
    if (!iso) return '—';
    try {
      return new Intl.DateTimeFormat('pt-BR', {
        dateStyle: 'short',
        timeStyle: 'short',
      }).format(new Date(iso));
    } catch {
      return iso;
    }
  }

  function generateStrongPassword(length = 20, useSymbols = true) {
    const lower = 'abcdefghijkmnopqrstuvwxyz';
    const upper = 'ABCDEFGHJKLMNPQRSTUVWXYZ';
    const digits = '23456789';
    const symbols = '!@#$%&*-_=+?';
    const pool = lower + upper + digits + (useSymbols ? symbols : '');

    const arr = new Uint32Array(length);
    window.crypto.getRandomValues(arr);
    let out = '';
    for (let i = 0; i < length; i++) {
      out += pool[arr[i] % pool.length];
    }
    return out;
  }

  function getAllItemPasswords(item) {
    if (item.type === 'note') return [];
    const pws = [];
    if (item.password) pws.push(item.password);
    if (Array.isArray(item.additionalAccounts)) {
      for (const acc of item.additionalAccounts) {
        if (acc && acc.password) pws.push(acc.password);
      }
    }
    return pws;
  }

  function getDuplicatePasswordSet() {
    const counts = new Map();
    for (const item of state.items) {
      for (const pw of getAllItemPasswords(item)) {
        counts.set(pw, (counts.get(pw) || 0) + 1);
      }
    }
    const dups = new Set();
    for (const [pw, c] of counts.entries()) {
      if (c > 1) dups.add(pw);
    }
    return dups;
  }

  function getFilteredItems() {
    const q = state.search.trim().toLowerCase();
    const dupSet = state.filter === 'duplicates' ? getDuplicatePasswordSet() : null;

    const filtered = state.items.filter((item) => {
      if (state.filter === 'favorites' && !item.favorite) return false;
      if (state.filter === 'notes' && item.type !== 'note') return false;
      if (state.filter === 'untagged' && item.tag) return false;
      const pws = getAllItemPasswords(item);
      if (state.filter === 'weak' && !pws.some((pw) => isWeakPassword(pw))) return false;
      if (state.filter === 'duplicates' && !pws.some((pw) => dupSet.has(pw))) return false;
      if (state.filter.startsWith('tag:')) {
        const targetTag = state.filter.slice(4);
        if ((item.tag || '') !== targetTag) return false;
      }

      if (!q) return true;
      const customMatch = Array.isArray(item.customFields)
        ? item.customFields.some(
            (cf) =>
              (cf.label || '').toLowerCase().includes(q) ||
              (cf.value || '').toLowerCase().includes(q)
          )
        : false;
      const accountMatch = Array.isArray(item.additionalAccounts)
        ? item.additionalAccounts.some(
            (acc) =>
              (acc.label || '').toLowerCase().includes(q) ||
              (acc.username || '').toLowerCase().includes(q)
          )
        : false;
      return (
        (item.title || '').toLowerCase().includes(q) ||
        (item.url || '').toLowerCase().includes(q) ||
        (item.username || '').toLowerCase().includes(q) ||
        (item.tag || '').toLowerCase().includes(q) ||
        (item.notes || '').toLowerCase().includes(q) ||
        customMatch ||
        accountMatch
      );
    });

    filtered.sort((a, b) => {
      if (state.sort === 'az') {
        return (a.title || '').localeCompare(b.title || '', 'pt-BR', { sensitivity: 'base' });
      }
      if (state.sort === 'za') {
        return (b.title || '').localeCompare(a.title || '', 'pt-BR', { sensitivity: 'base' });
      }
      if (state.sort === 'oldest') {
        return (a.updatedAt || '').localeCompare(b.updatedAt || '');
      }
      if (state.sort === 'tag') {
        const ta = a.tag || '\uffff';
        const tb = b.tag || '\uffff';
        const cmp = ta.localeCompare(tb, 'pt-BR', { sensitivity: 'base' });
        if (cmp !== 0) return cmp;
        return (a.title || '').localeCompare(b.title || '', 'pt-BR', { sensitivity: 'base' });
      }
      // default: recent (favorites pinned on top)
      if (Boolean(a.favorite) !== Boolean(b.favorite)) return a.favorite ? -1 : 1;
      return (b.updatedAt || '').localeCompare(a.updatedAt || '');
    });

    return filtered;
  }

  // Rendering
  function renderFilters() {
    const bar = $('filter-bar');
    const s = state.stats;
    const chips = [
      { key: 'all', label: 'Todos', count: s.total },
      { key: 'favorites', label: 'Favoritos', count: s.favorites },
    ];
    if (s.notesCount > 0) {
      chips.push({ key: 'notes', label: 'Textos (.txt)', count: s.notesCount });
    }

    for (const t of s.tags || []) {
      chips.push({ key: `tag:${t.name}`, label: t.name, count: t.count });
    }
    if ((s.tags || []).length > 0 && s.untaggedCount > 0) {
      chips.push({ key: 'untagged', label: 'Sem tag', count: s.untaggedCount });
    }
    if (s.weakCount > 0) {
      chips.push({ key: 'weak', label: 'Senhas fracas', count: s.weakCount, warn: true });
    }
    if (s.duplicatePasswordCount > 0) {
      chips.push({ key: 'duplicates', label: 'Repetidas', count: s.duplicatePasswordCount, warn: true });
    }

    let html = chips
      .map(
        (c) => `
      <button type="button" class="filter-chip ${c.warn ? 'warn' : ''} ${
          state.filter === c.key ? 'active' : ''
        }" data-filter="${escapeHtml(c.key)}">
        <span>${escapeHtml(c.label)}</span>
        <span class="chip-count">${c.count}</span>
      </button>`
      )
      .join('');

    const dupTotal = (s.exactDuplicateCount || 0) + (s.sameAccountConflictCount || 0);
    if (dupTotal > 0) {
      html += `
      <button type="button" class="filter-chip dup-chip" data-open-dups="1" title="Revisar e remover registros duplicados">
        <span>Duplicatas</span>
        <span class="chip-count">${s.exactDuplicateCount || dupTotal}</span>
      </button>`;
    }

    bar.innerHTML = html;

    // Update tag datalist for add/edit & bulk modals
    const dl = $('tags-datalist');
    dl.innerHTML = (s.tags || [])
      .map((t) => `<option value="${escapeHtml(t.name)}"></option>`)
      .join('');
  }

  function updateBulkBar() {
    const bar = $('bulk-bar');
    const btn = $('btn-toggle-select');
    if (!state.selectMode) {
      bar.classList.add('hidden');
      btn.classList.remove('active-toggle');
      btn.textContent = 'Selecionar';
      return;
    }
    bar.classList.remove('hidden');
    btn.classList.add('active-toggle');
    btn.textContent = 'Concluir';
    const n = state.bulkSelectedIds.size;
    $('bulk-count').textContent = `${n} ${n === 1 ? 'selecionado' : 'selecionados'}`;
  }

  function renderList() {
    const listEl = $('items-list');
    const filtered = getFilteredItems();
    $('item-counter').textContent = `${filtered.length} ${filtered.length === 1 ? 'item' : 'itens'}`;
    updateBulkBar();

    if (filtered.length === 0) {
      listEl.innerHTML = `<div class="list-empty">${
        state.items.length === 0
          ? 'Seu cofre está vazio.'
          : 'Nenhum registro encontrado com esse filtro.'
      }</div>`;
      return;
    }

    listEl.innerHTML = filtered
      .map((item) => {
        const active = item.id === state.selectedId ? 'active' : '';
        const isNote = item.type === 'note';
        const mono = isNote ? 'TXT' : getMonogram(item.title, item.url);
        const extraAccCount = !isNote && Array.isArray(item.additionalAccounts) ? item.additionalAccounts.length : 0;
        const notePreview = isNote
          ? item.hideContent
            ? 'Texto oculto (.txt)'
            : (String(item.notes || '').split(/\r?\n/).find((l) => l.trim()) || 'Nota de texto (.txt)').slice(0, 60)
          : '';
        const sub = isNote ? notePreview : item.username || item.url || item.tag || '—';
        const checked = state.bulkSelectedIds.has(item.id) ? 'checked' : '';
        return `
        <div class="ledger-row ${active}" data-id="${escapeHtml(item.id)}" role="button" tabindex="0">
          ${
            state.selectMode
              ? `<input type="checkbox" class="row-check" data-bulk-id="${escapeHtml(item.id)}" ${checked} aria-label="Selecionar ${escapeHtml(item.title)}" />`
              : `<div class="monogram ${isNote ? 'monogram-txt' : ''}">${escapeHtml(mono)}</div>`
          }
          <div class="row-meta">
            <div class="row-title-line">
              <span class="row-title">${escapeHtml(item.title)}</span>
              ${item.favorite ? '<span class="star-mark" title="Favorito">★</span>' : ''}
              ${
                extraAccCount > 0
                  ? `<span class="row-acc-badge" title="${extraAccCount + 1} contas neste site">${extraAccCount + 1} contas</span>`
                  : ''
              }
              ${item.tag ? `<span class="row-tag-dot">${escapeHtml(item.tag)}</span>` : ''}
            </div>
            <div class="row-sub">${escapeHtml(sub)}</div>
          </div>
          ${
            state.selectMode
              ? ''
              : `<div class="row-quick-actions">
            ${
              isNote
                ? item.notes
                  ? `<button type="button" class="quick-btn" data-quick-copy="note" data-id="${escapeHtml(
                      item.id
                    )}" title="Copiar texto">Copiar</button>`
                  : ''
                : `${
                    item.username
                      ? `<button type="button" class="quick-btn" data-quick-copy="user" data-id="${escapeHtml(
                          item.id
                        )}" title="Copiar usuário">User</button>`
                      : ''
                  }
                  ${
                    item.password
                      ? `<button type="button" class="quick-btn" data-quick-copy="pass" data-id="${escapeHtml(
                          item.id
                        )}" title="Copiar senha">Senha</button>`
                      : ''
                  }`
            }
          </div>`
          }
        </div>`;
      })
      .join('');
  }

  function renderDetail() {
    const emptyEl = $('detail-empty');
    const contentEl = $('detail-content');
    const workspace = $('workspace');
    const item = state.items.find((i) => i.id === state.selectedId);

    if (!item) {
      emptyEl.classList.remove('hidden');
      contentEl.classList.add('hidden');
      workspace.classList.remove('mobile-detail-open');
      return;
    }

    emptyEl.classList.add('hidden');
    contentEl.classList.remove('hidden');

    // Dedicated clean .txt viewer for text note entries
    if (item.type === 'note') {
      const hiddenByDefault = Boolean(item.hideContent);
      const isVisible = !hiddenByDefault || state.revealedNoteIds.has(item.id);
      const displayBody = isVisible ? item.notes || '—' : '••••••••••••••••••••••••••••';
      contentEl.innerHTML = `
        <button type="button" id="mobile-back" class="btn btn-ghost mobile-back-btn">← Voltar à lista</button>

        <div class="detail-header">
          <div class="detail-identity">
            <div class="monogram monogram-lg monogram-txt">TXT</div>
            <div>
              <h1 class="detail-title">${escapeHtml(item.title)}</h1>
              <div class="detail-url-row">
                <span class="pill pill-accent">Texto / .txt</span>
                ${item.tag ? `<span class="pill">${escapeHtml(item.tag)}</span>` : ''}
              </div>
            </div>
          </div>
          <div class="detail-actions">
            <button type="button" id="detail-fav" class="btn btn-ghost" title="Favorito">${
              item.favorite ? '★ Favorito' : '☆ Favoritar'
            }</button>
            <button type="button" id="detail-edit" class="btn btn-ghost">Editar</button>
            <button type="button" id="detail-delete" class="btn btn-danger-ghost">Excluir</button>
          </div>
        </div>

        <div class="cred-card">
          <div class="cred-top">
            <span class="cred-label">Conteúdo (.txt)</span>
            <div class="cred-btns">
              ${
                hiddenByDefault && item.notes
                  ? `<button type="button" class="btn-mini" id="detail-toggle-note">${
                      isVisible ? 'Ocultar' : 'Mostrar'
                    }</button>`
                  : ''
              }
              <button type="button" class="btn-mini" id="detail-download-txt">Baixar .txt</button>
              <button type="button" class="btn-mini" id="detail-copy-notes">Copiar</button>
            </div>
          </div>
          <pre class="txt-content-box ${isVisible ? '' : 'masked'}">${escapeHtml(displayBody)}</pre>
        </div>

        <div class="detail-footer">
          <span>Tipo: Texto (.txt)</span>
          <span>Atualizado: ${escapeHtml(formatDate(item.updatedAt))}</span>
        </div>
      `;
      return;
    }

    const mono = getMonogram(item.title, item.url);
    const link = safeHttpUrl(item.url);
    const isRevealed = state.revealedPasswordIds.has(item.id);
    const strength = evaluateStrength(item.password);
    const maskedPw = item.password ? '•'.repeat(Math.min(Math.max(item.password.length, 10), 20)) : '—';
    const extraAccounts = Array.isArray(item.additionalAccounts) ? item.additionalAccounts : [];
    const hasMultiAccounts = extraAccounts.length > 0;

    const primaryAccountHtml = hasMultiAccounts
      ? `
      <div class="account-block">
        <div class="account-block-head">
          <span class="account-block-title">Principal</span>
          <span class="account-block-index">Conta 1 de ${extraAccounts.length + 1}</span>
        </div>
        <div class="account-block-row">
          <div class="cred-top">
            <span class="cred-label">Usuário / Login</span>
            <button type="button" class="btn-mini" id="detail-copy-user">Copiar</button>
          </div>
          <div class="cred-value ${item.username ? '' : 'muted'}">${escapeHtml(item.username || '—')}</div>
        </div>
        <div class="account-block-row">
          <div class="cred-top">
            <span class="cred-label">Senha</span>
            <div class="cred-btns">
              ${
                item.password
                  ? `<button type="button" class="btn-mini" id="detail-toggle-pw">${
                      isRevealed ? 'Ocultar' : 'Mostrar'
                    }</button>`
                  : ''
              }
              <button type="button" class="btn-mini" id="detail-copy-pw">Copiar</button>
            </div>
          </div>
          <div class="cred-value ${item.password ? '' : 'muted'}">${escapeHtml(
        isRevealed ? item.password : maskedPw
      )}</div>
          ${
            item.password
              ? `
            <div class="strength-row">
              <div class="strength-track">
                <div class="strength-fill" style="width:${strength.pct}%; background:${strength.color};"></div>
              </div>
              <span class="strength-label" style="color:${strength.color};">${strength.label}</span>
            </div>`
              : ''
          }
        </div>
      </div>`
      : `
      <div class="cred-card">
        <div class="cred-top">
          <span class="cred-label">Usuário / Login</span>
          <button type="button" class="btn-mini" id="detail-copy-user">Copiar</button>
        </div>
        <div class="cred-value ${item.username ? '' : 'muted'}">${escapeHtml(item.username || '—')}</div>
      </div>

      <div class="cred-card">
        <div class="cred-top">
          <span class="cred-label">Senha</span>
          <div class="cred-btns">
            ${
              item.password
                ? `<button type="button" class="btn-mini" id="detail-toggle-pw">${
                    isRevealed ? 'Ocultar' : 'Mostrar'
                  }</button>`
                : ''
            }
            <button type="button" class="btn-mini" id="detail-copy-pw">Copiar</button>
          </div>
        </div>
        <div class="cred-value ${item.password ? '' : 'muted'}">${escapeHtml(
      isRevealed ? item.password : maskedPw
    )}</div>
        ${
          item.password
            ? `
          <div class="strength-row">
            <div class="strength-track">
              <div class="strength-fill" style="width:${strength.pct}%; background:${strength.color};"></div>
            </div>
            <span class="strength-label" style="color:${strength.color};">${strength.label}</span>
          </div>`
            : ''
        }
      </div>`;

    const extraAccountsHtml = extraAccounts
      .map((acc, idx) => {
        const accKey = `${item.id}:${idx}`;
        const accRevealed = state.revealedAccountKeys.has(accKey);
        const accStrength = evaluateStrength(acc.password);
        const accMasked = acc.password
          ? '•'.repeat(Math.min(Math.max(acc.password.length, 10), 20))
          : '—';
        const accTitle = acc.label || `Conta ${idx + 2}`;
        return `
        <div class="account-block">
          <div class="account-block-head">
            <span class="account-block-title">${escapeHtml(accTitle)}</span>
            <span class="account-block-index">Conta ${idx + 2} de ${extraAccounts.length + 1}</span>
          </div>
          <div class="account-block-row">
            <div class="cred-top">
              <span class="cred-label">Usuário / Login</span>
              <button type="button" class="btn-mini" data-copy-acc-user="${idx}">Copiar</button>
            </div>
            <div class="cred-value ${acc.username ? '' : 'muted'}">${escapeHtml(acc.username || '—')}</div>
          </div>
          <div class="account-block-row">
            <div class="cred-top">
              <span class="cred-label">Senha</span>
              <div class="cred-btns">
                ${
                  acc.password
                    ? `<button type="button" class="btn-mini" data-toggle-acc-pw="${escapeHtml(accKey)}">${
                        accRevealed ? 'Ocultar' : 'Mostrar'
                      }</button>`
                    : ''
                }
                <button type="button" class="btn-mini" data-copy-acc-pw="${idx}">Copiar</button>
              </div>
            </div>
            <div class="cred-value ${acc.password ? '' : 'muted'}">${escapeHtml(
          accRevealed ? acc.password : accMasked
        )}</div>
            ${
              acc.password
                ? `
              <div class="strength-row">
                <div class="strength-track">
                  <div class="strength-fill" style="width:${accStrength.pct}%; background:${accStrength.color};"></div>
                </div>
                <span class="strength-label" style="color:${accStrength.color};">${accStrength.label}</span>
              </div>`
                : ''
            }
          </div>
        </div>`;
      })
      .join('');

    const customFieldsHtml =
      Array.isArray(item.customFields) && item.customFields.length > 0
        ? `
        <div class="extra-fields-card">
          <div class="cred-label">Campos extras</div>
          ${item.customFields
            .map((cf, idx) => {
              const cfKey = `${item.id}:${idx}`;
              const cfVisible = !cf.secret || state.revealedCustomFieldKeys.has(cfKey);
              const displayVal = cfVisible ? cf.value : '••••••••••••';
              return `
              <div class="extra-field-item">
                <div class="extra-field-meta">
                  <div class="extra-field-name">${escapeHtml(cf.label || 'Campo')}</div>
                  <div class="extra-field-val">${escapeHtml(displayVal || '—')}</div>
                </div>
                <div class="cred-btns">
                  ${
                    cf.secret
                      ? `<button type="button" class="btn-mini" data-toggle-cf="${escapeHtml(cfKey)}">${
                          cfVisible ? 'Ocultar' : 'Mostrar'
                        }</button>`
                      : ''
                  }
                  <button type="button" class="btn-mini" data-copy-cf="${idx}">Copiar</button>
                </div>
              </div>`;
            })
            .join('')}
        </div>`
        : '';

    const notesHtml = item.notes
      ? `
      <div class="cred-card">
        <div class="cred-top">
          <span class="cred-label">Notas</span>
          <button type="button" class="btn-mini" id="detail-copy-notes">Copiar</button>
        </div>
        <div class="notes-value">${escapeHtml(item.notes)}</div>
      </div>`
      : '';

    contentEl.innerHTML = `
      <button type="button" id="mobile-back" class="btn btn-ghost mobile-back-btn">← Voltar à lista</button>

      <div class="detail-header">
        <div class="detail-identity">
          <div class="monogram monogram-lg">${escapeHtml(mono)}</div>
          <div>
            <h1 class="detail-title">${escapeHtml(item.title)}</h1>
            <div class="detail-url-row">
              ${
                link
                  ? `<a class="detail-url" href="${escapeHtml(link)}" target="_blank" rel="noopener noreferrer">${escapeHtml(item.url)}</a>`
                  : item.url
                  ? `<span class="detail-url">${escapeHtml(item.url)}</span>`
                  : ''
              }
              ${item.tag ? `<span class="pill">${escapeHtml(item.tag)}</span>` : ''}
            </div>
          </div>
        </div>
        <div class="detail-actions">
          <button type="button" id="detail-fav" class="btn btn-ghost" title="Favorito">${
            item.favorite ? '★ Favorito' : '☆ Favoritar'
          }</button>
          <button type="button" id="detail-edit" class="btn btn-ghost">Editar</button>
          <button type="button" id="detail-delete" class="btn btn-danger-ghost">Excluir</button>
        </div>
      </div>

      ${primaryAccountHtml}
      ${extraAccountsHtml}

      ${customFieldsHtml}
      ${notesHtml}

      <div class="detail-footer">
        <span>Origem: ${escapeHtml(formatSourceLabel(item.source))}</span>
        <span>Atualizado: ${escapeHtml(formatDate(item.updatedAt))}</span>
      </div>
    `;
  }

  function renderAll() {
    renderFilters();
    renderList();
    renderDetail();
  }

  async function refreshVault(selectIdAfter) {
    const data = await api('/api/items');
    state.items = data.items || [];
    state.stats = data.stats || { total: 0, favorites: 0, tags: [], weakCount: 0, duplicatePasswordCount: 0 };

    if (selectIdAfter) {
      state.selectedId = selectIdAfter;
    } else if (state.selectedId && !state.items.some((i) => i.id === state.selectedId)) {
      state.selectedId = null;
    }
    if (!state.selectedId && state.items.length > 0 && window.innerWidth > 820) {
      state.selectedId = state.items[0].id;
    }
    renderAll();
  }

  function setSetupRequired() {
    state.authenticated = false;
    state.items = [];
    state.selectedId = null;
    closeAllModals();
    $('app-view').classList.add('hidden');
    $('login-view').classList.add('hidden');
    $('setup-view').classList.remove('hidden');
    $('setup-user').focus();
  }

  function setLoggedIn(username) {
    state.authenticated = true;
    state.username = username || '';
    $('setup-view').classList.add('hidden');
    $('login-view').classList.add('hidden');
    $('app-view').classList.remove('hidden');
    $('cred-user').value = state.username;
  }

  function setLoggedOut() {
    state.authenticated = false;
    state.items = [];
    state.selectedId = null;
    state.revealedPasswordIds.clear();
    state.revealedAccountKeys.clear();
    state.revealedNoteIds.clear();
    state.revealedCustomFieldKeys.clear();
    closeAllModals();
    $('setup-view').classList.add('hidden');
    $('app-view').classList.add('hidden');
    $('login-view').classList.remove('hidden');
    $('login-pass').value = '';
    $('login-user').focus();
  }

  // Modals
  function openModal(id) {
    $(id).classList.remove('hidden');
  }
  function closeModal(id) {
    $(id).classList.add('hidden');
  }
  function closeAllModals() {
    for (const el of document.querySelectorAll('.modal-backdrop')) {
      el.classList.add('hidden');
    }
  }

  function renumberAccountCards() {
    const cards = $('accounts-builder').querySelectorAll('.acc-edit-card');
    cards.forEach((card, i) => {
      const num = card.querySelector('.acc-edit-num');
      if (num) num.textContent = `Conta ${i + 2}`;
    });
  }

  function addAccountRow(label = '', username = '', password = '') {
    const container = $('accounts-builder');
    const card = document.createElement('div');
    card.className = 'acc-edit-card';
    card.innerHTML = `
      <div class="acc-edit-head">
        <span class="acc-edit-num">Conta</span>
        <button type="button" class="btn-mini btn-mini-danger acc-remove" title="Remover conta">&times;</button>
      </div>
      <div class="grid-2">
        <input type="text" class="acc-label" autocomplete="off" placeholder="Rótulo (ex: Trabalho, Secundária)" value="${escapeHtml(label)}" />
        <input type="text" class="acc-username" autocomplete="off" placeholder="Usuário / E-mail" value="${escapeHtml(username)}" spellcheck="false" />
      </div>
      <div class="acc-edit-pass-row">
        <div class="input-with-action">
          <input type="password" class="acc-password mono" autocomplete="new-password" placeholder="Senha desta conta" value="${escapeHtml(password)}" spellcheck="false" />
          <button type="button" class="icon-btn-inline acc-toggle-pw" title="Mostrar ou ocultar" aria-label="Mostrar ou ocultar senha">
            <svg viewBox="0 0 24 24" width="15" height="15" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M1 12s4-8 11-8 11 8 11 8-4 8-11 8-11-8-11-8z"/><circle cx="12" cy="12" r="3"/></svg>
          </button>
        </div>
        <button type="button" class="btn-mini acc-gen-pw">Gerar</button>
      </div>
    `;
    card.querySelector('.acc-remove').addEventListener('click', () => {
      card.remove();
      renumberAccountCards();
    });
    card.querySelector('.acc-toggle-pw').addEventListener('click', () => {
      const inp = card.querySelector('.acc-password');
      inp.type = inp.type === 'password' ? 'text' : 'password';
    });
    card.querySelector('.acc-gen-pw').addEventListener('click', () => {
      const len = Number($('gen-length').value || 20);
      const sym = $('gen-symbols').checked;
      const inp = card.querySelector('.acc-password');
      inp.value = generateStrongPassword(len, sym);
      inp.type = 'text';
    });
    container.appendChild(card);
    renumberAccountCards();
  }

  function addCustomFieldRow(label = '', value = '', secret = false) {
    const container = $('custom-fields-builder');
    const row = document.createElement('div');
    row.className = 'cf-row';
    row.innerHTML = `
      <input type="text" class="cf-label" autocomplete="off" placeholder="Campo (ex: PIN)" value="${escapeHtml(label)}" />
      <input type="text" class="cf-value mono" autocomplete="off" placeholder="Valor" value="${escapeHtml(value)}" />
      <label class="cf-secret-label">
        <input type="checkbox" class="cf-secret" ${secret ? 'checked' : ''} />
        <span>Ocultar</span>
      </label>
      <button type="button" class="btn-mini cf-remove" title="Remover">&times;</button>
    `;
    row.querySelector('.cf-remove').addEventListener('click', () => row.remove());
    container.appendChild(row);
  }

  function setItemModalType(type) {
    const normalized = type === 'note' ? 'note' : 'login';
    $('item-type').value = normalized;
    for (const btn of document.querySelectorAll('[data-item-type]')) {
      btn.classList.toggle('active', btn.dataset.itemType === normalized);
    }
    const isNote = normalized === 'note';
    $('item-login-fields').classList.toggle('hidden', isNote);
    $('item-note-fields').classList.toggle('hidden', !isNote);
    $('item-title-label').textContent = isNote ? 'Título' : 'Nome / Serviço';
    $('item-title').placeholder = isNote
      ? 'Ex: Códigos de recuperação, Chave SSH, Anotação'
      : 'Ex: GitHub, Banco Inter, Netflix';
  }

  function openItemModal(item = null) {
    $('item-form-error').classList.add('hidden');
    $('item-id').value = item ? item.id : '';
    const itemType = item && item.type === 'note' ? 'note' : 'login';
    setItemModalType(itemType);
    $('modal-item-title').textContent = item ? 'Editar registro' : 'Novo registro';
    $('item-title').value = item ? item.title || '' : '';
    $('item-tag').value = item ? item.tag || '' : '';
    $('item-url').value = item ? item.url || '' : '';
    $('item-username').value = item ? item.username || '' : '';
    $('item-password').value = item ? item.password || '' : '';
    $('item-password').type = 'password';
    $('item-notes').value = item && itemType === 'login' ? item.notes || '' : '';
    $('item-note-body').value = item && itemType === 'note' ? item.notes || '' : '';
    $('item-hide-content').checked = Boolean(item && item.hideContent);
    $('item-favorite').checked = Boolean(item && item.favorite);

    const accBuilder = $('accounts-builder');
    accBuilder.innerHTML = '';
    if (item && Array.isArray(item.additionalAccounts)) {
      for (const acc of item.additionalAccounts) {
        addAccountRow(acc.label || '', acc.username || '', acc.password || '');
      }
    }

    const builder = $('custom-fields-builder');
    builder.innerHTML = '';
    if (item && Array.isArray(item.customFields)) {
      for (const cf of item.customFields) {
        addCustomFieldRow(cf.label || '', cf.value || '', Boolean(cf.secret));
      }
    }
    openModal('modal-item');
    setTimeout(() => $('item-title').focus(), 30);
  }

  function updateImportCommitButton() {
    const preview = state.importPreview;
    const btn = $('btn-commit-import');
    if (!preview || !preview.items.length) {
      btn.classList.add('hidden');
      return;
    }
    const mode = $('import-mode').value;
    const newCount = preview.newCount || 0;
    const updCount = preview.updateCandidates || 0;
    const dupCount = preview.exactDuplicates || 0;

    btn.classList.remove('hidden');
    if (mode === 'skip_duplicates') {
      if (newCount === 0) {
        btn.textContent = 'Nenhuma senha nova para importar';
        btn.disabled = true;
      } else {
        const skipped = dupCount + updCount;
        btn.textContent =
          skipped > 0
            ? `Importar ${newCount} novas (ignorar ${skipped} duplicatas)`
            : `Importar ${newCount} novas`;
        btn.disabled = false;
      }
    } else if (mode === 'update_duplicates') {
      if (newCount === 0 && updCount === 0) {
        btn.textContent = 'Tudo já está atualizado no cofre';
        btn.disabled = true;
      } else {
        btn.textContent = `Importar ${newCount} novas e atualizar ${updCount}`;
        btn.disabled = false;
      }
    } else if (mode === 'skip_exact') {
      const addTotal = newCount + updCount;
      if (addTotal === 0) {
        btn.textContent = 'Todas já existem no cofre';
        btn.disabled = true;
      } else {
        btn.textContent = `Importar ${addTotal} (ignorar ${dupCount} idênticas)`;
        btn.disabled = false;
      }
    } else {
      btn.textContent = `Importar todos os ${preview.items.length} registros`;
      btn.disabled = false;
    }
  }

  function openImportModal() {
    state.importPreview = null;
    $('csv-file-input').value = '';
    $('import-preview-area').classList.add('hidden');
    $('import-dup-banner').classList.add('hidden');
    $('btn-commit-import').classList.add('hidden');
    $('btn-commit-import').disabled = false;
    $('import-error').classList.add('hidden');
    openModal('modal-import');
  }

  async function handleCSVFile(file) {
    if (!file) return;
    $('import-error').classList.add('hidden');
    try {
      const csvText = await file.text();
      const preview = await api('/api/import/preview', {
        method: 'POST',
        body: JSON.stringify({ csvText }),
      });
      state.importPreview = preview;

      $('preview-format-pill').textContent = `Formato detectado: ${preview.formatLabel}`;
      const newCount = preview.newCount ?? preview.totalParsed - preview.exactDuplicates - preview.updateCandidates;
      const vaultDups = preview.vaultDuplicates || 0;
      const csvDups = preview.csvDuplicates || 0;
      const updCount = preview.updateCandidates || 0;
      $('preview-counts').textContent = `${newCount} novas · ${updCount} senha diferente · ${preview.exactDuplicates} idênticas`;

      const banner = $('import-dup-banner');
      if (preview.exactDuplicates > 0 || updCount > 0) {
        const parts = [];
        if (vaultDups > 0) parts.push(`<strong>${vaultDups}</strong> já existem no cofre`);
        if (csvDups > 0) parts.push(`<strong>${csvDups}</strong> repetidas no próprio arquivo`);
        if (updCount > 0) parts.push(`<strong>${updCount}</strong> com mesmo login e senha diferente`);
        banner.innerHTML = `Duplicatas detectadas: ${parts.join(' · ')}.`;
        banner.className = `import-dup-banner ${updCount > 0 ? 'warn' : ''}`;
      } else {
        banner.classList.add('hidden');
      }

      // Show new & password-different rows first so user immediately sees what's new
      const order = { new: 0, update: 1, duplicate: 2 };
      const sortedItems = [...preview.items].sort(
        (a, b) => (order[a._status] ?? 9) - (order[b._status] ?? 9)
      );

      const tbody = $('import-preview-body');
      const slice = sortedItems.slice(0, 140);
      tbody.innerHTML = slice
        .map((row) => {
          let badgeText = 'Nova';
          let badgeCls = 'status-new';
          if (row._status === 'duplicate') {
            badgeCls = 'status-duplicate';
            badgeText = row._dupReason === 'csv' ? 'Repetida no CSV' : 'Já no cofre';
          } else if (row._status === 'update') {
            badgeCls = 'status-update';
            badgeText = 'Senha diferente';
          }
          return `
          <tr>
            <td><span class="status-badge ${badgeCls}">${badgeText}</span></td>
            <td>${escapeHtml(row.title)}</td>
            <td class="mono">${escapeHtml(row.url || '—')}</td>
            <td class="mono">${escapeHtml(row.username || '—')}</td>
            <td class="mono">${row.password ? '••••••••' : '—'}</td>
          </tr>`;
        })
        .join('');

      if (sortedItems.length > 140) {
        tbody.innerHTML += `<tr><td colspan="5" style="text-align:center;color:#8B8B96;">+ ${
          sortedItems.length - 140
        } itens adicionais</td></tr>`;
      }

      $('import-preview-area').classList.remove('hidden');
      if (preview.items.length > 0) {
        updateImportCommitButton();
      } else {
        $('import-error').textContent = 'Nenhuma senha válida encontrada nesse arquivo.';
        $('import-error').classList.remove('hidden');
      }
    } catch (err) {
      $('import-error').textContent = err.message;
      $('import-error').classList.remove('hidden');
    }
  }

  // Organize & Duplicates Modal
  function switchOrgTab(tab) {
    state.orgTab = tab;
    for (const btn of document.querySelectorAll('.org-tab')) {
      btn.classList.toggle('active', btn.dataset.orgTab === tab);
    }
    $('org-pane-duplicates').classList.toggle('hidden', tab !== 'duplicates');
    $('org-pane-autocat').classList.toggle('hidden', tab !== 'autocat');
    $('org-pane-tags').classList.toggle('hidden', tab !== 'tags');

    if (tab === 'duplicates') loadDuplicatesTab();
    if (tab === 'autocat') loadAutoCatTab();
    if (tab === 'tags') renderTagsManagerTab();
  }

  function openOrganizeModal(initialTab = 'duplicates') {
    openModal('modal-organize');
    switchOrgTab(initialTab);
  }

  async function loadDuplicatesTab() {
    $('dup-summary').textContent = 'Analisando cofre...';
    $('dup-exact-list').innerHTML = '';
    $('dup-conflict-list').innerHTML = '';
    $('btn-remove-exact-dups').classList.add('hidden');
    $('dup-conflict-section').classList.add('hidden');
    $('dup-selected-bar').classList.add('hidden');
    state.dupCheckedIds.clear();
    state.dupRevealedIds.clear();

    try {
      const data = await api('/api/duplicates');
      state.dupData = data;
      // Pre-check only the redundant copies of exact verified duplicates
      for (const g of data.exactGroups || []) {
        for (const rem of g.remove || []) {
          state.dupCheckedIds.add(rem.id);
        }
      }
      renderDuplicatesTab();
    } catch (err) {
      $('dup-summary').textContent = err.message;
    }
  }

  function renderDuplicatesTab() {
    const data = state.dupData;
    if (!data) return;

    const exactGroups = data.exactGroups || [];
    const conflictGroups = data.sameAccountGroups || [];
    const exactCount = data.exactDuplicateCount || 0;

    if (exactCount === 0 && conflictGroups.length === 0) {
      $('dup-summary').textContent = 'Nenhuma duplicata encontrada — seu cofre está limpo.';
      $('dup-exact-list').innerHTML =
        '<div class="list-empty">Todos os seus registros são únicos.</div>';
      $('btn-remove-exact-dups').classList.add('hidden');
      $('dup-conflict-section').classList.add('hidden');
      $('dup-selected-bar').classList.add('hidden');
      return;
    }

    $('dup-summary').textContent = `${exactCount} ${
      exactCount === 1 ? 'duplicata verificada' : 'duplicatas verificadas'
    } · ${conflictGroups.length} ${
      conflictGroups.length === 1 ? 'conflito de senha' : 'conflitos de senha'
    }`;

    const removeExactBtn = $('btn-remove-exact-dups');
    if (exactCount > 0) {
      removeExactBtn.textContent = `Remover ${exactCount} ${
        exactCount === 1 ? 'duplicata verificada' : 'duplicatas verificadas'
      }`;
      removeExactBtn.classList.remove('hidden');
    } else {
      removeExactBtn.classList.add('hidden');
    }

    if (exactGroups.length > 0) {
      $('dup-exact-list').innerHTML = exactGroups
        .map((g) => {
          const rows = [
            `<div class="dup-item-row">
              <div class="dup-item-left">
                <span class="status-badge status-new">Manter</span>
                <div class="dup-item-info">
                  <div class="dup-item-title">${escapeHtml(g.keep.title)}</div>
                  <div class="dup-item-sub">${escapeHtml(g.keep.url || '—')} · ${escapeHtml(
              formatSourceLabel(g.keep.source)
            )}</div>
                </div>
              </div>
              <div class="dup-item-right">
                ${g.keep.tag ? `<span class="pill">${escapeHtml(g.keep.tag)}</span>` : ''}
                ${g.keep.favorite ? '<span class="star-mark">★</span>' : ''}
              </div>
            </div>`,
            ...g.remove.map((r) => {
              const checked = state.dupCheckedIds.has(r.id) ? 'checked' : '';
              return `
              <div class="dup-item-row">
                <label class="dup-item-left" style="cursor:pointer;">
                  <input type="checkbox" class="row-check" data-dup-check="${escapeHtml(r.id)}" ${checked} />
                  <span class="status-badge status-duplicate">Cópia</span>
                  <div class="dup-item-info">
                    <div class="dup-item-title">${escapeHtml(r.title)}</div>
                    <div class="dup-item-sub">${escapeHtml(r.url || '—')} · ${escapeHtml(
                formatSourceLabel(r.source)
              )}</div>
                  </div>
                </label>
              </div>`;
            }),
          ].join('');

          return `
          <div class="dup-group">
            <div class="dup-group-head">
              <span class="dup-group-host">${escapeHtml(g.host)}</span>
              <span class="dup-group-user">${escapeHtml(g.username || '(sem usuário)')}</span>
            </div>
            ${rows}
          </div>`;
        })
        .join('');
    } else {
      $('dup-exact-list').innerHTML =
        '<div class="list-empty" style="padding:18px;">Nenhuma duplicata idêntica encontrada.</div>';
    }

    if (conflictGroups.length > 0) {
      $('dup-conflict-section').classList.remove('hidden');
      $('dup-conflict-list').innerHTML = conflictGroups
        .map((g) => {
          const rows = g.items
            .map((it) => {
              const checked = state.dupCheckedIds.has(it.id) ? 'checked' : '';
              const revealed = state.dupRevealedIds.has(it.id);
              const pwPreview = it.password
                ? revealed
                  ? it.password
                  : '••••••••'
                : '(vazia)';
              return `
              <div class="dup-item-row">
                <label class="dup-item-left" style="cursor:pointer;">
                  <input type="checkbox" class="row-check" data-dup-check="${escapeHtml(it.id)}" ${checked} />
                  <div class="dup-item-info">
                    <div class="dup-item-title">${escapeHtml(it.title)}</div>
                    <div class="dup-item-sub">${escapeHtml(pwPreview)} · ${escapeHtml(
                formatDate(it.updatedAt)
              )}</div>
                  </div>
                </label>
                <div class="dup-item-right">
                  ${
                    it.password
                      ? `<button type="button" class="btn-mini" data-dup-reveal="${escapeHtml(it.id)}">${
                          revealed ? 'Ocultar' : 'Ver senha'
                        }</button>`
                      : ''
                  }
                </div>
              </div>`;
            })
            .join('');
          return `
          <div class="dup-group">
            <div class="dup-group-head">
              <span class="dup-group-host">${escapeHtml(g.host)}</span>
              <span class="dup-group-user">${escapeHtml(g.username)}</span>
            </div>
            ${rows}
          </div>`;
        })
        .join('');
    } else {
      $('dup-conflict-section').classList.add('hidden');
    }

    updateDupSelectedBar();
  }

  function updateDupSelectedBar() {
    const count = state.dupCheckedIds.size;
    const bar = $('dup-selected-bar');
    if (count > 0) {
      bar.classList.remove('hidden');
      $('btn-remove-selected-dups').textContent = `Remover ${count} ${
        count === 1 ? 'item marcado' : 'itens marcados'
      }`;
    } else {
      bar.classList.add('hidden');
    }
  }

  async function removeDuplicateIds(ids) {
    if (!ids.length) return;
    if (
      !window.confirm(
        `Remover ${ids.length} ${
          ids.length === 1 ? 'registro duplicado' : 'registros duplicados'
        }? Um backup criptografado será salvo automaticamente antes.`
      )
    ) {
      return;
    }
    try {
      const res = await api('/api/duplicates/remove', {
        method: 'POST',
        body: JSON.stringify({ ids }),
      });
      await refreshVault();
      await loadDuplicatesTab();
      showToast(`${res.removed} duplicatas removidas`);
    } catch (err) {
      showToast(err.message, 'err');
    }
  }

  async function loadAutoCatTab() {
    $('autocat-status').textContent = 'Analisando domínios...';
    $('autocat-preview-wrap').classList.add('hidden');
    $('btn-apply-autocat').classList.add('hidden');
    const overwrite = $('autocat-overwrite').checked;
    try {
      const res = await api('/api/tags/auto-categorize', {
        method: 'POST',
        body: JSON.stringify({ apply: false, overwrite }),
      });
      state.autoCatData = res;
      if (res.count === 0) {
        $('autocat-status').textContent =
          'Nenhuma nova categoria sugerida com os filtros atuais.';
        return;
      }
      $('autocat-status').textContent = `${res.count} ${
        res.count === 1 ? 'registro pode ser categorizado' : 'registros podem ser categorizados'
      } automaticamente:`;
      $('autocat-preview-body').innerHTML = (res.suggestions || [])
        .map(
          (s) => `
          <tr>
            <td>${escapeHtml(s.title)}</td>
            <td class="mono">${escapeHtml(s.url || '—')}</td>
            <td>${escapeHtml(s.currentTag || '—')}</td>
            <td><span class="status-badge status-new">${escapeHtml(s.suggestedTag)}</span></td>
          </tr>`
        )
        .join('');
      $('autocat-preview-wrap').classList.remove('hidden');
      $('btn-apply-autocat').textContent = `Aplicar em ${res.count} itens`;
      $('btn-apply-autocat').classList.remove('hidden');
    } catch (err) {
      $('autocat-status').textContent = err.message;
    }
  }

  function renderTagsManagerTab() {
    const listEl = $('tags-manager-list');
    const tags = state.stats.tags || [];
    if (tags.length === 0) {
      listEl.innerHTML =
        '<div class="list-empty">Você ainda não tem nenhuma tag criada. Use "Auto-organizar" ou edite seus registros.</div>';
      return;
    }
    listEl.innerHTML = tags
      .map(
        (t) => `
        <div class="tag-mgr-row">
          <div class="tag-mgr-left">
            <span class="tag-mgr-name">${escapeHtml(t.name)}</span>
            <span class="pill">${t.count} ${t.count === 1 ? 'item' : 'itens'}</span>
          </div>
          <div class="tag-mgr-actions">
            <button type="button" class="btn-mini" data-tag-rename="${escapeHtml(t.name)}">Renomear</button>
            <button type="button" class="btn-mini btn-mini-danger" data-tag-clear="${escapeHtml(t.name)}">Limpar tag</button>
          </div>
        </div>`
      )
      .join('');
  }

  function formatBytes(bytes) {
    const b = Number(bytes || 0);
    if (b < 1024) return `${b} B`;
    if (b < 1024 * 1024) return `${(b / 1024).toFixed(1)} KB`;
    return `${(b / (1024 * 1024)).toFixed(2)} MB`;
  }

  function renderBackupsList(data) {
    const listEl = $('backups-list');
    const summaryEl = $('backups-summary');
    const delAllBtn = $('btn-delete-all-backups');
    const backups = (data && data.backups) || [];

    if (backups.length === 0) {
      summaryEl.textContent = 'Nenhum backup interno salvo.';
      delAllBtn.classList.add('hidden');
      listEl.innerHTML = '';
      return;
    }

    summaryEl.textContent = `${backups.length} ${
      backups.length === 1 ? 'backup salvo' : 'backups salvos'
    } · ${formatBytes(data.totalSizeBytes)}`;
    delAllBtn.classList.remove('hidden');

    listEl.innerHTML = backups
      .map((b) => {
        const countLabel =
          b.itemCount !== null && b.itemCount !== undefined
            ? `${b.itemCount} ${b.itemCount === 1 ? 'item' : 'itens'}`
            : 'criptografado';
        return `
        <div class="backup-row">
          <div class="backup-meta">
            <div class="backup-date">${escapeHtml(formatDate(b.createdAt))}</div>
            <div class="backup-sub">${escapeHtml(countLabel)} · ${escapeHtml(formatBytes(b.sizeBytes))}</div>
          </div>
          <div class="cred-btns">
            <button type="button" class="btn-mini" data-backup-restore="${escapeHtml(b.filename)}">Restaurar</button>
            <button type="button" class="btn-mini btn-mini-danger" data-backup-delete="${escapeHtml(b.filename)}">Excluir</button>
          </div>
        </div>`;
      })
      .join('');
  }

  async function loadBackups() {
    $('backups-summary').textContent = 'Carregando backups...';
    try {
      const data = await api('/api/backups');
      renderBackupsList(data);
    } catch (err) {
      $('backups-summary').textContent = err.message;
    }
  }

  function openSettingsModal() {
    const s = state.stats;
    $('settings-stats').innerHTML = `
      <div class="stat-box"><div class="stat-num">${s.total}</div><div class="stat-lbl">Total</div></div>
      <div class="stat-box"><div class="stat-num">${s.favorites}</div><div class="stat-lbl">Favoritos</div></div>
      <div class="stat-box"><div class="stat-num" style="color:${
        s.weakCount > 0 ? '#F87171' : '#34D399'
      }">${s.weakCount}</div><div class="stat-lbl">Fracas</div></div>
      <div class="stat-box"><div class="stat-num" style="color:${
        s.duplicatePasswordCount > 0 ? '#FBBF24' : '#34D399'
      }">${s.duplicatePasswordCount}</div><div class="stat-lbl">Repetidas</div></div>
    `;
    $('cred-current').value = '';
    $('cred-user').value = state.username;
    $('cred-new-pass').value = '';
    $('cred-error').classList.add('hidden');

    // Populate export tag scope selector
    const exportTagSel = $('export-tag');
    exportTagSel.innerHTML =
      `<option value="">Todas as senhas (${s.total})</option>` +
      (s.tags || [])
        .map(
          (t) =>
            `<option value="${escapeHtml(t.name)}">Tag: ${escapeHtml(t.name)} (${t.count})</option>`
        )
        .join('');

    openModal('modal-settings');
    loadBackups();
  }

  // Event wiring
  function bindEvents() {
    // First-time setup form
    $('toggle-setup-pass').addEventListener('click', () => {
      const inp = $('setup-pass');
      const next = inp.type === 'password' ? 'text' : 'password';
      inp.type = next;
      $('setup-pass-confirm').type = next;
    });

    $('setup-form').addEventListener('submit', async (e) => {
      e.preventDefault();
      $('setup-error').classList.add('hidden');
      const username = $('setup-user').value.trim();
      const password = $('setup-pass').value;
      const confirmPassword = $('setup-pass-confirm').value;

      if (password !== confirmPassword) {
        $('setup-error').textContent = 'As senhas não coincidem.';
        $('setup-error').classList.remove('hidden');
        return;
      }

      const btn = $('setup-submit');
      btn.disabled = true;
      try {
        const res = await api('/api/auth/setup', {
          method: 'POST',
          body: JSON.stringify({ username, password, confirmPassword }),
        });
        setLoggedIn(res.username);
        await refreshVault();
        showToast('Acesso inicial criado');
      } catch (err) {
        $('setup-error').textContent = err.message;
        $('setup-error').classList.remove('hidden');
      } finally {
        btn.disabled = false;
      }
    });

    // Login form
    $('toggle-login-pass').addEventListener('click', () => {
      const inp = $('login-pass');
      inp.type = inp.type === 'password' ? 'text' : 'password';
    });

    $('login-form').addEventListener('submit', async (e) => {
      e.preventDefault();
      $('login-error').classList.add('hidden');
      const btn = $('login-submit');
      btn.disabled = true;
      try {
        const res = await api('/api/auth/login', {
          method: 'POST',
          body: JSON.stringify({
            username: $('login-user').value.trim(),
            password: $('login-pass').value,
          }),
        });
        setLoggedIn(res.username);
        await refreshVault();
      } catch (err) {
        $('login-error').textContent = err.message;
        $('login-error').classList.remove('hidden');
      } finally {
        btn.disabled = false;
      }
    });

    // Topbar actions
    $('search-input').addEventListener('input', (e) => {
      state.search = e.target.value;
      renderList();
    });

    $('btn-new').addEventListener('click', () => openItemModal(null));
    $('empty-new').addEventListener('click', () => openItemModal(null));
    $('btn-settings-organize').addEventListener('click', () => {
      closeModal('modal-settings');
      openOrganizeModal('duplicates');
    });
    $('btn-import').addEventListener('click', openImportModal);
    $('empty-import').addEventListener('click', openImportModal);
    $('btn-settings').addEventListener('click', openSettingsModal);

    // Sort & Multi-select toolbar
    $('sort-select').addEventListener('change', (e) => {
      state.sort = e.target.value;
      renderList();
    });

    $('btn-toggle-select').addEventListener('click', () => {
      state.selectMode = !state.selectMode;
      if (!state.selectMode) state.bulkSelectedIds.clear();
      renderList();
    });

    $('bulk-select-all').addEventListener('click', () => {
      for (const item of getFilteredItems()) {
        state.bulkSelectedIds.add(item.id);
      }
      renderList();
    });

    $('bulk-clear').addEventListener('click', () => {
      state.bulkSelectedIds.clear();
      renderList();
    });

    const runBulk = async (action, extra = {}) => {
      const ids = Array.from(state.bulkSelectedIds);
      if (!ids.length) {
        showToast('Selecione pelo menos um item', 'err');
        return;
      }
      if (
        action === 'delete' &&
        !window.confirm(`Excluir ${ids.length} registros selecionados? Um backup automático será salvo antes.`)
      ) {
        return;
      }
      try {
        const res = await api('/api/items/bulk', {
          method: 'POST',
          body: JSON.stringify({ ids, action, ...extra }),
        });
        state.bulkSelectedIds.clear();
        state.selectMode = false;
        await refreshVault();
        const label =
          action === 'delete'
            ? `${res.affected} excluídos`
            : action === 'set_tag'
            ? `Tag aplicada em ${res.affected} itens`
            : `${res.affected} atualizados`;
        showToast(label);
      } catch (err) {
        showToast(err.message, 'err');
      }
    };

    $('bulk-apply-tag').addEventListener('click', () => {
      runBulk('set_tag', { tag: $('bulk-tag-input').value.trim() });
    });
    $('bulk-fav').addEventListener('click', () => runBulk('favorite'));
    $('bulk-delete').addEventListener('click', () => runBulk('delete'));

    // Organize & Duplicates modal events
    for (const tabBtn of document.querySelectorAll('.org-tab')) {
      tabBtn.addEventListener('click', () => switchOrgTab(tabBtn.dataset.orgTab));
    }

    $('btn-remove-exact-dups').addEventListener('click', () => {
      if (!state.dupData) return;
      const ids = [];
      for (const g of state.dupData.exactGroups || []) {
        for (const r of g.remove || []) ids.push(r.id);
      }
      removeDuplicateIds(ids);
    });

    $('btn-remove-selected-dups').addEventListener('click', () => {
      removeDuplicateIds(Array.from(state.dupCheckedIds));
    });

    $('org-pane-duplicates').addEventListener('change', (e) => {
      const cb = e.target.closest('[data-dup-check]');
      if (!cb) return;
      const id = cb.dataset.dupCheck;
      if (cb.checked) state.dupCheckedIds.add(id);
      else state.dupCheckedIds.delete(id);
      updateDupSelectedBar();
    });

    $('org-pane-duplicates').addEventListener('click', (e) => {
      const btn = e.target.closest('[data-dup-reveal]');
      if (!btn) return;
      const id = btn.dataset.dupReveal;
      if (state.dupRevealedIds.has(id)) state.dupRevealedIds.delete(id);
      else state.dupRevealedIds.add(id);
      renderDuplicatesTab();
    });

    $('autocat-overwrite').addEventListener('change', loadAutoCatTab);

    $('btn-apply-autocat').addEventListener('click', async () => {
      const overwrite = $('autocat-overwrite').checked;
      const btn = $('btn-apply-autocat');
      btn.disabled = true;
      try {
        const res = await api('/api/tags/auto-categorize', {
          method: 'POST',
          body: JSON.stringify({ apply: true, overwrite }),
        });
        await refreshVault();
        await loadAutoCatTab();
        showToast(`${res.count} itens organizados com tags`);
      } catch (err) {
        showToast(err.message, 'err');
      } finally {
        btn.disabled = false;
      }
    });

    $('tags-manager-list').addEventListener('click', async (e) => {
      const ren = e.target.closest('[data-tag-rename]');
      if (ren) {
        const fromTag = ren.dataset.tagRename;
        const toTag = window.prompt(`Renomear tag "${fromTag}" para:`, fromTag);
        if (toTag === null || toTag.trim() === '' || toTag.trim() === fromTag) return;
        try {
          const res = await api('/api/tags/rename', {
            method: 'POST',
            body: JSON.stringify({ fromTag, toTag: toTag.trim() }),
          });
          if (state.filter === `tag:${fromTag}`) state.filter = `tag:${toTag.trim()}`;
          await refreshVault();
          renderTagsManagerTab();
          showToast(`Tag renomeada em ${res.affected} itens`);
        } catch (err) {
          showToast(err.message, 'err');
        }
        return;
      }

      const clr = e.target.closest('[data-tag-clear]');
      if (clr) {
        const fromTag = clr.dataset.tagClear;
        if (
          !window.confirm(
            `Remover a etiqueta "${fromTag}" de todos os registros? (As senhas NÃO serão apagadas.)`
          )
        ) {
          return;
        }
        try {
          const res = await api('/api/tags/rename', {
            method: 'POST',
            body: JSON.stringify({ fromTag, toTag: '' }),
          });
          if (state.filter === `tag:${fromTag}`) state.filter = 'all';
          await refreshVault();
          renderTagsManagerTab();
          showToast(`Tag removida de ${res.affected} itens`);
        } catch (err) {
          showToast(err.message, 'err');
        }
      }
    });

    const doLock = async () => {
      try {
        await api('/api/auth/logout', { method: 'POST' });
      } catch {
        // Ignore logout network error
      }
      setLoggedOut();
    };
    $('btn-lock').addEventListener('click', doLock);
    $('btn-settings-lock').addEventListener('click', doLock);

    // Filter chips
    $('filter-bar').addEventListener('click', (e) => {
      const dupChip = e.target.closest('[data-open-dups]');
      if (dupChip) {
        openOrganizeModal('duplicates');
        return;
      }
      const btn = e.target.closest('[data-filter]');
      if (!btn) return;
      state.filter = btn.dataset.filter;
      renderFilters();
      renderList();
    });

    // List selection & quick-copy
    $('items-list').addEventListener('click', (e) => {
      const cb = e.target.closest('[data-bulk-id]');
      if (cb) {
        e.stopPropagation();
        const id = cb.dataset.bulkId;
        if (cb.checked) state.bulkSelectedIds.add(id);
        else state.bulkSelectedIds.delete(id);
        updateBulkBar();
        return;
      }

      const quickBtn = e.target.closest('[data-quick-copy]');
      if (quickBtn) {
        e.stopPropagation();
        const item = state.items.find((i) => i.id === quickBtn.dataset.id);
        if (!item) return;
        if (quickBtn.dataset.quickCopy === 'user') {
          copyToClipboard(item.username, 'Usuário copiado');
        } else if (quickBtn.dataset.quickCopy === 'note') {
          copyToClipboard(item.notes, 'Texto copiado');
        } else {
          copyToClipboard(item.password, 'Senha copiada');
        }
        return;
      }

      const row = e.target.closest('.ledger-row');
      if (!row) return;
      if (state.selectMode) {
        const id = row.dataset.id;
        if (state.bulkSelectedIds.has(id)) state.bulkSelectedIds.delete(id);
        else state.bulkSelectedIds.add(id);
        renderList();
        return;
      }
      state.selectedId = row.dataset.id;
      $('workspace').classList.add('mobile-detail-open');
      renderList();
      renderDetail();
    });

    $('items-list').addEventListener('keydown', (e) => {
      if (e.key === 'Enter' || e.key === ' ') {
        const row = e.target.closest('.ledger-row');
        if (row) {
          e.preventDefault();
          row.click();
        }
      }
    });

    // Detail pane delegated actions
    $('detail-content').addEventListener('click', async (e) => {
      const item = state.items.find((i) => i.id === state.selectedId);
      if (!item) return;

      const t = e.target;
      if (t.id === 'mobile-back') {
        $('workspace').classList.remove('mobile-detail-open');
        return;
      }
      if (t.id === 'detail-copy-user') {
        copyToClipboard(item.username, 'Usuário copiado');
        return;
      }
      if (t.id === 'detail-copy-pw') {
        copyToClipboard(item.password, 'Senha copiada');
        return;
      }
      if (t.id === 'detail-copy-notes') {
        copyToClipboard(item.notes, item.type === 'note' ? 'Texto copiado' : 'Notas copiadas');
        return;
      }
      if (t.id === 'detail-toggle-note') {
        if (state.revealedNoteIds.has(item.id)) {
          state.revealedNoteIds.delete(item.id);
        } else {
          state.revealedNoteIds.add(item.id);
        }
        renderDetail();
        return;
      }
      if (t.id === 'detail-download-txt') {
        const blob = new Blob([item.notes || ''], { type: 'text/plain;charset=utf-8' });
        const url = URL.createObjectURL(blob);
        const a = document.createElement('a');
        const safeName = (item.title || 'nota').replace(/[^\w\s.-]+/g, '').trim() || 'nota';
        a.href = url;
        a.download = `${safeName}.txt`;
        document.body.appendChild(a);
        a.click();
        document.body.removeChild(a);
        URL.revokeObjectURL(url);
        return;
      }
      if (t.id === 'detail-toggle-pw') {
        if (state.revealedPasswordIds.has(item.id)) {
          state.revealedPasswordIds.delete(item.id);
        } else {
          state.revealedPasswordIds.add(item.id);
        }
        renderDetail();
        return;
      }
      if (t.dataset.copyAccUser !== undefined) {
        const acc = (item.additionalAccounts || [])[Number(t.dataset.copyAccUser)];
        if (acc) copyToClipboard(acc.username, `Usuário (${acc.label || 'Conta ' + (Number(t.dataset.copyAccUser) + 2)}) copiado`);
        return;
      }
      if (t.dataset.copyAccPw !== undefined) {
        const acc = (item.additionalAccounts || [])[Number(t.dataset.copyAccPw)];
        if (acc) copyToClipboard(acc.password, `Senha (${acc.label || 'Conta ' + (Number(t.dataset.copyAccPw) + 2)}) copiada`);
        return;
      }
      if (t.dataset.toggleAccPw) {
        const key = t.dataset.toggleAccPw;
        if (state.revealedAccountKeys.has(key)) {
          state.revealedAccountKeys.delete(key);
        } else {
          state.revealedAccountKeys.add(key);
        }
        renderDetail();
        return;
      }
      if (t.dataset.toggleCf) {
        const key = t.dataset.toggleCf;
        if (state.revealedCustomFieldKeys.has(key)) {
          state.revealedCustomFieldKeys.delete(key);
        } else {
          state.revealedCustomFieldKeys.add(key);
        }
        renderDetail();
        return;
      }
      if (t.dataset.copyCf !== undefined) {
        const cf = (item.customFields || [])[Number(t.dataset.copyCf)];
        if (cf) copyToClipboard(cf.value, `${cf.label || 'Campo'} copiado`);
        return;
      }
      if (t.id === 'detail-fav') {
        try {
          await api(`/api/items/${encodeURIComponent(item.id)}/favorite`, { method: 'PATCH' });
          await refreshVault(item.id);
        } catch (err) {
          showToast(err.message, 'err');
        }
        return;
      }
      if (t.id === 'detail-edit') {
        openItemModal(item);
        return;
      }
      if (t.id === 'detail-delete') {
        if (!window.confirm(`Excluir "${item.title}" do cofre?`)) return;
        try {
          await api(`/api/items/${encodeURIComponent(item.id)}`, { method: 'DELETE' });
          state.selectedId = null;
          await refreshVault();
          showToast('Registro excluído');
        } catch (err) {
          showToast(err.message, 'err');
        }
      }
    });

    // Item Modal
    for (const typeBtn of document.querySelectorAll('[data-item-type]')) {
      typeBtn.addEventListener('click', () => setItemModalType(typeBtn.dataset.itemType));
    }

    $('toggle-item-pass').addEventListener('click', () => {
      const inp = $('item-password');
      inp.type = inp.type === 'password' ? 'text' : 'password';
    });

    $('btn-generate-pw').addEventListener('click', () => {
      const len = Number($('gen-length').value || 20);
      const sym = $('gen-symbols').checked;
      const inp = $('item-password');
      inp.value = generateStrongPassword(len, sym);
      inp.type = 'text';
    });

    $('btn-add-account').addEventListener('click', () => {
      addAccountRow('', '', '');
    });

    $('btn-add-custom-field').addEventListener('click', () => {
      addCustomFieldRow('', '', false);
    });

    $('item-form').addEventListener('submit', async (e) => {
      e.preventDefault();
      $('item-form-error').classList.add('hidden');
      const id = $('item-id').value;
      const itemType = $('item-type').value === 'note' ? 'note' : 'login';

      let payload;
      if (itemType === 'note') {
        payload = {
          type: 'note',
          title: $('item-title').value.trim(),
          tag: $('item-tag').value.trim(),
          notes: $('item-note-body').value,
          hideContent: $('item-hide-content').checked,
          favorite: $('item-favorite').checked,
        };
      } else {
        const additionalAccounts = [];
        for (const card of $('accounts-builder').querySelectorAll('.acc-edit-card')) {
          const label = card.querySelector('.acc-label').value.trim();
          const username = card.querySelector('.acc-username').value.trim();
          const password = card.querySelector('.acc-password').value;
          if (label || username || password) {
            additionalAccounts.push({ label, username, password });
          }
        }

        const customFields = [];
        for (const row of $('custom-fields-builder').querySelectorAll('.cf-row')) {
          const label = row.querySelector('.cf-label').value.trim();
          const value = row.querySelector('.cf-value').value;
          const secret = row.querySelector('.cf-secret').checked;
          if (label || value) {
            customFields.push({ label: label || 'Campo', value, secret });
          }
        }

        payload = {
          type: 'login',
          title: $('item-title').value.trim(),
          tag: $('item-tag').value.trim(),
          url: $('item-url').value.trim(),
          username: $('item-username').value.trim(),
          password: $('item-password').value,
          notes: $('item-notes').value.trim(),
          favorite: $('item-favorite').checked,
          additionalAccounts,
          customFields,
        };
      }

      const btn = $('btn-save-item');
      btn.disabled = true;
      try {
        const res = id
          ? await api(`/api/items/${encodeURIComponent(id)}`, {
              method: 'PUT',
              body: JSON.stringify(payload),
            })
          : await api('/api/items', {
              method: 'POST',
              body: JSON.stringify(payload),
            });
        closeModal('modal-item');
        await refreshVault(res.item.id);
        $('workspace').classList.add('mobile-detail-open');
        showToast(id ? 'Registro atualizado' : 'Registro salvo');
      } catch (err) {
        $('item-form-error').textContent = err.message;
        $('item-form-error').classList.remove('hidden');
      } finally {
        btn.disabled = false;
      }
    });

    // CSV Dropzone & Import
    const dz = $('csv-dropzone');
    const fi = $('csv-file-input');
    dz.addEventListener('click', () => fi.click());
    dz.addEventListener('keydown', (e) => {
      if (e.key === 'Enter' || e.key === ' ') {
        e.preventDefault();
        fi.click();
      }
    });
    dz.addEventListener('dragover', (e) => {
      e.preventDefault();
      dz.classList.add('dragover');
    });
    dz.addEventListener('dragleave', () => dz.classList.remove('dragover'));
    dz.addEventListener('drop', (e) => {
      e.preventDefault();
      dz.classList.remove('dragover');
      if (e.dataTransfer.files && e.dataTransfer.files[0]) {
        handleCSVFile(e.dataTransfer.files[0]);
      }
    });
    fi.addEventListener('change', () => {
      if (fi.files && fi.files[0]) handleCSVFile(fi.files[0]);
    });

    $('import-mode').addEventListener('change', updateImportCommitButton);

    $('btn-commit-import').addEventListener('click', async () => {
      if (!state.importPreview || !state.importPreview.items.length) return;
      const btn = $('btn-commit-import');
      btn.disabled = true;
      try {
        const res = await api('/api/import/commit', {
          method: 'POST',
          body: JSON.stringify({
            items: state.importPreview.items,
            mode: $('import-mode').value,
          }),
        });
        closeModal('modal-import');
        await refreshVault();
        showToast(
          `Importação: ${res.imported} novas, ${res.updated} atualizadas, ${res.skipped} ignoradas`
        );
      } catch (err) {
        $('import-error').textContent = err.message;
        $('import-error').classList.remove('hidden');
      } finally {
        btn.disabled = false;
      }
    });

    // Settings
    $('btn-export-csv').addEventListener('click', () => {
      const fmt = encodeURIComponent($('export-format').value || 'chrome');
      const tag = $('export-tag').value || '';
      const qs = tag ? `?format=${fmt}&tag=${encodeURIComponent(tag)}` : `?format=${fmt}`;
      window.location.href = `/api/export/csv${qs}`;
      showToast('Download do .csv iniciado');
    });

    $('btn-create-backup').addEventListener('click', async () => {
      const btn = $('btn-create-backup');
      btn.disabled = true;
      try {
        const data = await api('/api/backups', { method: 'POST' });
        renderBackupsList(data);
        showToast('Backup criado');
      } catch (err) {
        showToast(err.message, 'err');
      } finally {
        btn.disabled = false;
      }
    });

    $('btn-delete-all-backups').addEventListener('click', async () => {
      if (
        !window.confirm(
          'Apagar todos os backups internos salvos? (Suas senhas atuais no cofre NÃO serão afetadas.)'
        )
      ) {
        return;
      }
      try {
        const data = await api('/api/backups', { method: 'DELETE' });
        renderBackupsList(data);
        showToast(`${data.deleted} backups apagados`);
      } catch (err) {
        showToast(err.message, 'err');
      }
    });

    $('backups-list').addEventListener('click', async (e) => {
      const delBtn = e.target.closest('[data-backup-delete]');
      if (delBtn) {
        const filename = delBtn.dataset.backupDelete;
        if (!window.confirm('Excluir este backup? (Seu cofre atual não será alterado.)')) return;
        try {
          const data = await api(`/api/backups/${encodeURIComponent(filename)}`, {
            method: 'DELETE',
          });
          renderBackupsList(data);
          showToast('Backup excluído');
        } catch (err) {
          showToast(err.message, 'err');
        }
        return;
      }

      const restBtn = e.target.closest('[data-backup-restore]');
      if (restBtn) {
        const filename = restBtn.dataset.backupRestore;
        if (
          !window.confirm(
            'Restaurar o cofre para este backup? Um backup de segurança do estado atual será criado antes.'
          )
        ) {
          return;
        }
        try {
          const data = await api(`/api/backups/${encodeURIComponent(filename)}/restore`, {
            method: 'POST',
          });
          renderBackupsList(data);
          await refreshVault();
          showToast(`Backup restaurado (${data.restoredCount} itens)`);
        } catch (err) {
          showToast(err.message, 'err');
        }
      }
    });

    $('credentials-form').addEventListener('submit', async (e) => {
      e.preventDefault();
      $('cred-error').classList.add('hidden');
      try {
        const res = await api('/api/auth/credentials', {
          method: 'POST',
          body: JSON.stringify({
            currentPassword: $('cred-current').value,
            newUsername: $('cred-user').value.trim(),
            newPassword: $('cred-new-pass').value,
          }),
        });
        state.username = res.username;
        closeModal('modal-settings');
        showToast('Acesso atualizado');
      } catch (err) {
        $('cred-error').textContent = err.message;
        $('cred-error').classList.remove('hidden');
      }
    });

    // Modal close buttons (do not close on outside click/drag to prevent losing edits)
    for (const btn of document.querySelectorAll('[data-close]')) {
      btn.addEventListener('click', () => closeModal(btn.dataset.close));
    }

    // Keyboard shortcuts
    document.addEventListener('keydown', (e) => {
      if (e.key === 'Escape') {
        const openModals = Array.from(document.querySelectorAll('.modal-backdrop:not(.hidden)'));
        if (openModals.length > 0) {
          openModals.forEach((m) => m.classList.add('hidden'));
          return;
        }
        if (document.activeElement === $('search-input') && $('search-input').value) {
          $('search-input').value = '';
          state.search = '';
          renderList();
        }
        return;
      }

      if (e.key === '/' && state.authenticated) {
        const tag = (document.activeElement && document.activeElement.tagName) || '';
        if (!['INPUT', 'TEXTAREA', 'SELECT'].includes(tag)) {
          e.preventDefault();
          $('search-input').focus();
        }
      }
    });
  }

  async function init() {
    bindEvents();
    try {
      const status = await api('/api/auth/status');
      if (status.setupRequired) {
        setSetupRequired();
      } else if (status.authenticated) {
        setLoggedIn(status.username);
        await refreshVault();
      } else {
        setLoggedOut();
      }
    } catch {
      setLoggedOut();
    }
  }

  init();
})();
