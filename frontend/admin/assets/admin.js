// ══════════════════════════════════════════════
//  API wrapper — handles session cookies + CSRF automatically
// ══════════════════════════════════════════════
function getCookie(name){
  const m = document.cookie.match('(^|;)\\s*' + name + '\\s*=\\s*([^;]+)');
  return m ? m.pop() : '';
}

async function api(path, opts = {}) {
  const method = (opts.method || 'GET').toUpperCase();
  const headers = Object.assign({}, opts.headers || {});
  if (opts.body) headers['Content-Type'] = 'application/json';
  if (method !== 'GET' && method !== 'HEAD') {
    headers['X-CSRF-Token'] = getCookie('sentinel_admin_csrf');
  }
  const resp = await fetch(path, {
    method, headers, credentials: 'same-origin',
    body: opts.body ? JSON.stringify(opts.body) : undefined,
  });
  if (resp.status === 401) {
    showLogin();
    throw new Error('Session expired — please log in again.');
  }
  let data = null;
  try { data = await resp.json(); } catch (e) { /* no body */ }
  if (!resp.ok) {
    const msg = (data && data.detail) ? data.detail : `Request failed (${resp.status})`;
    throw new Error(typeof msg === 'string' ? msg : JSON.stringify(msg));
  }
  return data;
}

function qs(params) {
  const clean = Object.fromEntries(Object.entries(params).filter(([,v]) => v !== '' && v !== null && v !== undefined));
  return new URLSearchParams(clean).toString();
}

function toast(msg, type = 'ok') {
  const el = document.getElementById('toast');
  el.textContent = msg;
  el.className = 'toast ' + type;
  el.style.display = 'block';
  clearTimeout(toast._t);
  toast._t = setTimeout(() => { el.style.display = 'none'; }, 3500);
}

function escHtml(s) {
  return String(s === null || s === undefined ? '' : s)
    .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
}

function fmtDate(iso) {
  if (!iso) return '—';
  const d = new Date(iso);
  return d.toLocaleString();
}

// ══════════════════════════════════════════════
//  Auth / shell
// ══════════════════════════════════════════════
let CURRENT_ADMIN = null;

function showLogin() {
  document.getElementById('loginScreen').style.display = 'flex';
  document.getElementById('app').style.display = 'none';
}

function showApp() {
  document.getElementById('loginScreen').style.display = 'none';
  document.getElementById('app').style.display = 'flex';
}

async function checkSession() {
  try {
    CURRENT_ADMIN = await api('/api/admin/auth/me');
    applyRolePermissions();
    renderWho();
    showApp();
    navigate('dashboard');
  } catch (e) {
    showLogin();
  }
}

function applyRolePermissions() {
  const isAuditor = CURRENT_ADMIN.role === 'auditor';
  document.querySelectorAll('[data-requires-write]').forEach(el => {
    el.style.display = isAuditor ? 'none' : '';
  });
  document.querySelectorAll('[data-requires-super-admin]').forEach(el => {
    el.style.display = CURRENT_ADMIN.role === 'super_admin' ? '' : 'none';
  });
}

function renderWho() {
  document.getElementById('whoBox').innerHTML =
    `<div class="who">${escHtml(CURRENT_ADMIN.username)}</div><div>${escHtml(CURRENT_ADMIN.role)}</div>`;
}

document.getElementById('loginForm').addEventListener('submit', async (e) => {
  e.preventDefault();
  const username = document.getElementById('loginUsername').value.trim();
  const password = document.getElementById('loginPassword').value;
  const mfa = document.getElementById('loginMfa').value.trim();
  const errEl = document.getElementById('loginErr');
  errEl.style.display = 'none';
  const btn = document.getElementById('loginBtn');
  btn.disabled = true; btn.textContent = 'SIGNING IN...';
  try {
    const body = { username, password };
    if (mfa) body.mfa_code = mfa;
    const res = await api('/api/admin/auth/login', { method: 'POST', body });
    CURRENT_ADMIN = res.admin;
    applyRolePermissions();
    renderWho();
    showApp();
    navigate('dashboard');
  } catch (err) {
    errEl.textContent = err.message;
    errEl.style.display = 'block';
  } finally {
    btn.disabled = false; btn.textContent = 'SIGN IN';
  }
});

document.getElementById('logoutBtn').addEventListener('click', async () => {
  try { await api('/api/admin/auth/logout', { method: 'POST' }); } catch (e) {}
  CURRENT_ADMIN = null;
  showLogin();
});

// ══════════════════════════════════════════════
//  Navigation
// ══════════════════════════════════════════════
const VIEWS = ['dashboard', 'keys', 'rotation', 'scanner', 'netproxies', 'logs', 'security', 'audit', 'admins'];

function navigate(view) {
  VIEWS.forEach(v => {
    document.getElementById('view-' + v).classList.toggle('active', v === view);
    const nav = document.getElementById('nav-' + v);
    if (nav) nav.classList.toggle('active', v === view);
  });
  const loaders = {
    dashboard: loadDashboard, keys: loadKeys, rotation: loadRotation, scanner: loadScanner, netproxies: loadNetProxies,
    logs: loadNetworkLogs, security: loadSecurityEvents, audit: loadAuditLogs, admins: loadAdmins,
  };
  if (loaders[view]) loaders[view]();
}

document.querySelectorAll('.nav-item').forEach(el => {
  el.addEventListener('click', () => navigate(el.dataset.view));
});

// ══════════════════════════════════════════════
//  Dashboard
// ══════════════════════════════════════════════
async function loadDashboard() {
  const el = document.getElementById('view-dashboard');
  try {
    const s = await api('/api/admin/dashboard/summary');
    const maxCount = Math.max(1, ...s.requests_per_day.map(d => d.count));
    el.innerHTML = `
      <h1>Dashboard</h1>
      <div class="view-sub">// Overview · last updated ${new Date().toLocaleTimeString()}</div>
      <div class="cards">
        <div class="card"><div class="k">Requests (all time)</div><div class="v">${s.total_requests_all_time}</div></div>
        <div class="card"><div class="k">Requests today</div><div class="v">${s.requests_today}</div></div>
        <div class="card"><div class="k">Active keys</div><div class="v green">${s.active_keys}</div></div>
        <div class="card"><div class="k">Expired keys</div><div class="v yellow">${s.expired_keys}</div></div>
        <div class="card"><div class="k">Disabled keys</div><div class="v red">${s.disabled_keys}</div></div>
        <div class="card"><div class="k">Quota exhausted</div><div class="v red">${s.quota_exhausted_keys}</div></div>
        <div class="card"><div class="k">Rate-limited keys (today)</div><div class="v yellow">${s.rate_limited_keys}</div></div>
        <div class="card"><div class="k">Error rate</div><div class="v ${s.error_rate_percent > 5 ? 'red' : ''}">${s.error_rate_percent}%</div></div>
      </div>
      <div class="panel">
        <h2>Requests per day (last 7 days)</h2>
        <div style="display:flex;align-items:flex-end;gap:10px;height:120px">
          ${s.requests_per_day.map(d => `
            <div style="flex:1;display:flex;flex-direction:column;align-items:center;gap:6px">
              <div style="width:100%;background:linear-gradient(180deg,var(--accent),var(--accent2));border-radius:3px 3px 0 0;
                height:${Math.max(4, (d.count / maxCount) * 90)}px" title="${d.count} requests"></div>
              <div style="font-size:9px;color:var(--muted2)" class="mono">${d.date.slice(5)}</div>
            </div>`).join('')}
        </div>
      </div>
      <div class="panel">
        <h2>HTTP status code breakdown</h2>
        ${Object.keys(s.status_code_breakdown).length === 0 ? '<div class="empty">No requests logged yet.</div>' :
          `<table><thead><tr><th>Status</th><th>Count</th></tr></thead><tbody>
            ${Object.entries(s.status_code_breakdown).map(([code, count]) => `
              <tr><td>${code}</td><td>${count}</td></tr>`).join('')}
          </tbody></table>`}
      </div>
      <div class="panel">
        <h2>Recent security events</h2>
        ${s.recent_security_events.length === 0 ? '<div class="empty">No security events recorded.</div>' :
          `<table><thead><tr><th>Time</th><th>Type</th><th>Severity</th><th>Description</th></tr></thead><tbody>
            ${s.recent_security_events.map(ev => `
              <tr><td>${fmtDate(ev.timestamp)}</td><td>${escHtml(ev.event_type)}</td>
                <td><span class="badge ${ev.severity}">${ev.severity}</span></td>
                <td>${escHtml(ev.description)}</td></tr>`).join('')}
          </tbody></table>`}
      </div>`;
  } catch (e) {
    el.innerHTML = `<h1>Dashboard</h1><div class="empty">Failed to load: ${escHtml(e.message)}</div>`;
  }
}

// ══════════════════════════════════════════════
//  API Keys
// ══════════════════════════════════════════════
const keysState = { page: 1, pageSize: 10, search: '', provider: '', status: '' };

async function loadKeys() {
  const el = document.getElementById('view-keys');
  el.innerHTML = `
    <h1>API Key Management</h1>
    <div class="view-sub">// Provider credentials used by WebPwn Collective's recon/AI engines</div>
    <div class="panel">
      <div class="toolbar">
        <input id="keySearch" placeholder="Search by name..." value="${escHtml(keysState.search)}">
        <select id="keyProviderFilter">
          <option value="">All providers</option>
          ${['shodan','virustotal','openai','grok','nvd'].map(p => `<option value="${p}" ${keysState.provider===p?'selected':''}>${p}</option>`).join('')}
        </select>
        <select id="keyStatusFilter">
          <option value="">All statuses</option>
          ${['active','disabled','revoked','expired','quota_exhausted','standby'].map(s => `<option value="${s}" ${keysState.status===s?'selected':''}>${s}</option>`).join('')}
        </select>
        <button class="btn-ghost" id="keyFilterBtn">Apply</button>
        <button class="btn-ghost" data-requires-write style="margin-left:auto" id="newKeyBtn">+ New Key</button>
      </div>
      <div id="keysTableWrap"><div class="empty">Loading...</div></div>
      <div class="pagination" id="keysPagination"></div>
    </div>`;
  applyRolePermissions();
  document.getElementById('keyFilterBtn').onclick = () => {
    keysState.search = document.getElementById('keySearch').value;
    keysState.provider = document.getElementById('keyProviderFilter').value;
    keysState.status = document.getElementById('keyStatusFilter').value;
    keysState.page = 1;
    renderKeysTable();
  };
  document.getElementById('newKeyBtn').onclick = openCreateKeyModal;
  renderKeysTable();
}

async function renderKeysTable() {
  const wrap = document.getElementById('keysTableWrap');
  const pager = document.getElementById('keysPagination');
  try {
    const params = qs({
      search: keysState.search, provider: keysState.provider, status: keysState.status,
      page: keysState.page, page_size: keysState.pageSize,
    });
    const res = await api('/api/admin/keys?' + params);
    if (res.items.length === 0) {
      wrap.innerHTML = '<div class="empty">No API keys match these filters.</div>';
      pager.innerHTML = '';
      return;
    }
    wrap.innerHTML = `<table><thead><tr>
      <th>Name</th><th>Provider</th><th>Preview</th><th>Status</th><th>Usage</th><th>Expires</th><th>Created</th><th></th>
    </tr></thead><tbody>
      ${res.items.map(k => `
        <tr>
          <td>${escHtml(k.name)}</td>
          <td>${escHtml(k.provider)}</td>
          <td>${escHtml(k.masked_preview)}</td>
          <td><span class="badge ${k.status}">${k.status}</span></td>
          <td>${k.quota_limit ? `
            <div style="display:flex;align-items:center;gap:6px">
              <div class="bar-bg"><div class="bar-fill ${k.usage_percent >= 90 ? 'danger' : ''}" style="width:${Math.min(100, k.usage_percent || 0)}%"></div></div>
              <span>${k.usage_count}/${k.quota_limit}</span>
            </div>` : `${k.usage_count} (unlimited)`}
          </td>
          <td>${k.expires_at ? fmtDate(k.expires_at) : '—'}</td>
          <td>${fmtDate(k.created_at)}</td>
          <td data-requires-write>
            ${k.status !== 'revoked' ? `<button class="btn-danger" onclick="revokeKey('${k.id}')">Revoke</button>` : ''}
          </td>
        </tr>`).join('')}
    </tbody></table>`;
    applyRolePermissions();
    const totalPages = Math.max(1, Math.ceil(res.total / res.page_size));
    pager.innerHTML = `
      <button class="btn-ghost" ${keysState.page<=1?'disabled':''} onclick="changeKeysPage(-1)">Prev</button>
      <span>Page ${res.page} / ${totalPages} (${res.total} total)</span>
      <button class="btn-ghost" ${keysState.page>=totalPages?'disabled':''} onclick="changeKeysPage(1)">Next</button>`;
  } catch (e) {
    wrap.innerHTML = `<div class="empty">Failed to load keys: ${escHtml(e.message)}</div>`;
  }
}

function changeKeysPage(delta) { keysState.page += delta; renderKeysTable(); }

async function revokeKey(id) {
  if (!confirm('Revoke this API key? This cannot be undone and the key will stop working immediately.')) return;
  try {
    await api(`/api/admin/keys/${id}/revoke`, { method: 'POST' });
    toast('Key revoked.');
    renderKeysTable();
  } catch (e) {
    toast(e.message, 'err');
  }
}

function openCreateKeyModal() {
  const backdrop = document.getElementById('modalBackdrop');
  document.getElementById('modalBody').innerHTML = `
    <h3>New API Key</h3>
    <div class="field"><label>Name</label><input id="mkName" placeholder="e.g. VirusTotal Primary"></div>
    <div class="field"><label>Provider</label>
      <select id="mkProvider">
        <option value="shodan">Shodan</option><option value="virustotal">VirusTotal</option>
        <option value="openai">OpenAI</option><option value="grok">xAI / Grok</option>
        <option value="nvd">NVD</option><option value="custom">Custom...</option>
      </select>
    </div>
    <div class="field"><label>Secret value</label><input id="mkSecret" type="password" placeholder="Paste the real provider key"></div>
    <div class="hint">This will be encrypted at rest and never shown again after creation.</div>
    <div class="row2" style="margin-top:14px">
      <div class="field"><label>Quota period</label>
        <select id="mkPeriod"><option value="daily">Daily</option><option value="weekly">Weekly</option>
          <option value="monthly">Monthly</option><option value="total">Total</option></select>
      </div>
      <div class="field"><label>Quota limit (blank = unlimited)</label><input id="mkLimit" type="number" min="0"></div>
    </div>
    <div class="field"><label>Rotation threshold %</label><input id="mkThreshold" type="number" value="90" min="1" max="100"></div>
    <div class="modal-actions">
      <button class="btn-ghost" onclick="closeModal()">Cancel</button>
      <button class="btn" style="width:auto" id="mkSubmit">Create Key</button>
    </div>`;
  backdrop.classList.add('open');
  document.getElementById('mkSubmit').onclick = async () => {
    try {
      const payload = {
        name: document.getElementById('mkName').value.trim(),
        provider: document.getElementById('mkProvider').value,
        secret: document.getElementById('mkSecret').value,
        quota_period: document.getElementById('mkPeriod').value,
        rotation_threshold_percent: parseInt(document.getElementById('mkThreshold').value || '90', 10),
      };
      const limitVal = document.getElementById('mkLimit').value;
      if (limitVal) payload.quota_limit = parseInt(limitVal, 10);
      if (!payload.name || !payload.provider || !payload.secret) {
        toast('Name, provider, and secret are required.', 'err'); return;
      }
      await api('/api/admin/keys', { method: 'POST', body: payload });
      toast('API key created.');
      closeModal();
      renderKeysTable();
    } catch (e) {
      toast(e.message, 'err');
    }
  };
}

function closeModal() { document.getElementById('modalBackdrop').classList.remove('open'); }

// ══════════════════════════════════════════════
//  Rotation
// ══════════════════════════════════════════════
async function loadRotation() {
  const el = document.getElementById('view-rotation');
  el.innerHTML = `
    <h1>Key Rotation</h1>
    <div class="view-sub">// Automatic replacement when a provider key exhausts its quota</div>
    <div class="panel"><h2>Rotation policies</h2><div id="policiesWrap"><div class="empty">Loading...</div></div></div>
    <div class="panel"><h2>Rotation history</h2><div id="rotHistWrap"><div class="empty">Loading...</div></div></div>`;
  try {
    const policies = await api('/api/admin/rotation/policies');
    const providers = ['shodan', 'virustotal', 'openai', 'grok', 'nvd'];
    const byProvider = Object.fromEntries(policies.map(p => [p.provider, p]));
    document.getElementById('policiesWrap').innerHTML = `
      <table><thead><tr><th>Provider</th><th>Auto-rotate</th><th>Threshold %</th><th>Max active keys</th><th></th></tr></thead>
      <tbody>${providers.map(p => {
        const pol = byProvider[p] || { auto_rotate: false, rotation_threshold_percent: 90, max_active_keys: 1 };
        return `<tr>
          <td>${p}</td>
          <td><input type="checkbox" id="auto-${p}" ${pol.auto_rotate ? 'checked' : ''} data-requires-write></td>
          <td><input type="number" id="thresh-${p}" value="${pol.rotation_threshold_percent}" style="width:70px" data-requires-write></td>
          <td><input type="number" id="max-${p}" value="${pol.max_active_keys}" style="width:60px" data-requires-write></td>
          <td data-requires-write><button class="btn-ghost" onclick="savePolicy('${p}')">Save</button></td>
        </tr>`;
      }).join('')}</tbody></table>`;
    applyRolePermissions();
  } catch (e) {
    document.getElementById('policiesWrap').innerHTML = `<div class="empty">${escHtml(e.message)}</div>`;
  }
  try {
    const hist = await api('/api/admin/rotation/history?page_size=20');
    document.getElementById('rotHistWrap').innerHTML = hist.items.length === 0 ? '<div class="empty">No rotations yet.</div>' :
      `<table><thead><tr><th>Time</th><th>Provider</th><th>Reason</th><th>Triggered by</th><th>Success</th><th>Detail</th></tr></thead><tbody>
        ${hist.items.map(h => `<tr><td>${fmtDate(h.created_at)}</td><td>${escHtml(h.provider)}</td><td>${escHtml(h.reason)}</td>
          <td>${escHtml(h.triggered_by)}</td><td><span class="badge ${h.success ? 'active' : 'revoked'}">${h.success}</span></td>
          <td>${escHtml(h.detail || '')}</td></tr>`).join('')}
      </tbody></table>`;
  } catch (e) {
    document.getElementById('rotHistWrap').innerHTML = `<div class="empty">${escHtml(e.message)}</div>`;
  }
}

async function savePolicy(provider) {
  try {
    const payload = {
      auto_rotate: document.getElementById(`auto-${provider}`).checked,
      rotation_threshold_percent: parseInt(document.getElementById(`thresh-${provider}`).value, 10),
      max_active_keys: parseInt(document.getElementById(`max-${provider}`).value, 10),
    };
    await api(`/api/admin/rotation/policies/${provider}`, { method: 'PUT', body: payload });
    toast(`Policy for ${provider} saved.`);
  } catch (e) {
    toast(e.message, 'err');
  }
}

// ══════════════════════════════════════════════
//  Network logs
// ══════════════════════════════════════════════
const logsState = { page: 1, endpoint: '', status_code: '' };

async function loadNetworkLogs() {
  const el = document.getElementById('view-logs');
  el.innerHTML = `
    <h1>Network Logs</h1>
    <div class="view-sub">// Every request the backend handled — secrets and credentials are never written here</div>
    <div class="panel">
      <div class="toolbar">
        <input id="logEndpoint" placeholder="Filter by endpoint...">
        <input id="logStatus" placeholder="Status code" type="number" style="min-width:100px">
        <button class="btn-ghost" id="logFilterBtn">Apply</button>
      </div>
      <div id="logsTableWrap"><div class="empty">Loading...</div></div>
      <div class="pagination" id="logsPagination"></div>
    </div>`;
  document.getElementById('logFilterBtn').onclick = () => {
    logsState.endpoint = document.getElementById('logEndpoint').value;
    logsState.status_code = document.getElementById('logStatus').value;
    logsState.page = 1;
    renderLogsTable();
  };
  renderLogsTable();
}

async function renderLogsTable() {
  const wrap = document.getElementById('logsTableWrap');
  const pager = document.getElementById('logsPagination');
  try {
    const params = qs({ endpoint: logsState.endpoint, status_code: logsState.status_code, page: logsState.page, page_size: 25 });
    const res = await api('/api/admin/logs/network?' + params);
    if (res.items.length === 0) { wrap.innerHTML = '<div class="empty">No matching log entries.</div>'; pager.innerHTML = ''; return; }
    wrap.innerHTML = `<table><thead><tr><th>Time</th><th>IP</th><th>Method</th><th>Endpoint</th><th>Status</th><th>Latency</th><th>Error</th></tr></thead><tbody>
      ${res.items.map(l => `<tr><td>${fmtDate(l.timestamp)}</td><td>${escHtml(l.ip_address || '—')}</td><td>${l.method}</td>
        <td>${escHtml(l.endpoint)}</td><td><span class="badge ${l.status_code >= 400 ? 'revoked' : 'active'}">${l.status_code}</span></td>
        <td>${l.response_time_ms}ms</td><td>${escHtml(l.error_message || '')}</td></tr>`).join('')}
    </tbody></table>`;
    const totalPages = Math.max(1, Math.ceil(res.total / res.page_size));
    pager.innerHTML = `<button class="btn-ghost" ${logsState.page<=1?'disabled':''} onclick="changeLogsPage(-1)">Prev</button>
      <span>Page ${res.page} / ${totalPages} (${res.total} total)</span>
      <button class="btn-ghost" ${logsState.page>=totalPages?'disabled':''} onclick="changeLogsPage(1)">Next</button>`;
  } catch (e) {
    wrap.innerHTML = `<div class="empty">${escHtml(e.message)}</div>`;
  }
}
function changeLogsPage(delta) { logsState.page += delta; renderLogsTable(); }

// ══════════════════════════════════════════════
//  Security events
// ══════════════════════════════════════════════
async function loadSecurityEvents() {
  const el = document.getElementById('view-security');
  el.innerHTML = `<h1>Security Events</h1><div class="view-sub">// Auth failures, lockouts, quota exhaustion, rotation outcomes</div>
    <div class="panel"><div id="secTableWrap"><div class="empty">Loading...</div></div></div>`;
  try {
    const res = await api('/api/admin/logs/security-events?page_size=50');
    const wrap = document.getElementById('secTableWrap');
    wrap.innerHTML = res.items.length === 0 ? '<div class="empty">No security events recorded.</div>' :
      `<table><thead><tr><th>Time</th><th>Type</th><th>Severity</th><th>Description</th><th>Source IP</th></tr></thead><tbody>
        ${res.items.map(ev => `<tr><td>${fmtDate(ev.timestamp)}</td><td>${escHtml(ev.event_type)}</td>
          <td><span class="badge ${ev.severity}">${ev.severity}</span></td><td>${escHtml(ev.description)}</td>
          <td>${escHtml(ev.source_ip || '—')}</td></tr>`).join('')}
      </tbody></table>`;
  } catch (e) {
    document.getElementById('secTableWrap').innerHTML = `<div class="empty">${escHtml(e.message)}</div>`;
  }
}

// ══════════════════════════════════════════════
//  Audit log
// ══════════════════════════════════════════════
async function loadAuditLogs() {
  const el = document.getElementById('view-audit');
  el.innerHTML = `<h1>Admin Audit Log</h1><div class="view-sub">// Every administrator action, immutable</div>
    <div class="panel"><div id="auditTableWrap"><div class="empty">Loading...</div></div></div>`;
  try {
    const res = await api('/api/admin/logs/audit?page_size=50');
    const wrap = document.getElementById('auditTableWrap');
    wrap.innerHTML = res.items.length === 0 ? '<div class="empty">No audit entries yet.</div>' :
      `<table><thead><tr><th>Time</th><th>Admin</th><th>Action</th><th>Target</th><th>Details</th></tr></thead><tbody>
        ${res.items.map(a => `<tr><td>${fmtDate(a.timestamp)}</td><td>${escHtml(a.admin_username)}</td>
          <td>${escHtml(a.action)}</td><td>${escHtml(a.target_type || '')} ${escHtml(a.target_id || '')}</td>
          <td class="mono" style="font-size:10px">${escHtml(JSON.stringify(a.details || {}))}</td></tr>`).join('')}
      </tbody></table>`;
  } catch (e) {
    document.getElementById('auditTableWrap').innerHTML = `<div class="empty">${escHtml(e.message)}</div>`;
  }
}

// ══════════════════════════════════════════════
//  Admins (Super Admin only)
// ══════════════════════════════════════════════
async function loadAdmins() {
  const el = document.getElementById('view-admins');
  if (CURRENT_ADMIN.role !== 'super_admin') {
    el.innerHTML = '<h1>Administrators</h1><div class="empty">Super Admin role required to view this page.</div>';
    return;
  }
  el.innerHTML = `<h1>Administrators</h1><div class="view-sub">// Manage admin accounts and roles</div>
    <div class="panel">
      <div class="toolbar"><button class="btn-ghost" id="newAdminBtn">+ New Admin</button></div>
      <div id="adminsTableWrap"><div class="empty">Loading...</div></div>
    </div>`;
  document.getElementById('newAdminBtn').onclick = openCreateAdminModal;
  try {
    const admins = await api('/api/admin/auth/admins');
    document.getElementById('adminsTableWrap').innerHTML =
      `<table><thead><tr><th>Username</th><th>Email</th><th>Role</th><th>Active</th><th>MFA</th><th>Last login</th></tr></thead><tbody>
        ${admins.map(a => `<tr><td>${escHtml(a.username)}</td><td>${escHtml(a.email)}</td><td>${escHtml(a.role)}</td>
          <td>${a.is_active ? 'Yes' : 'No'}</td><td>${a.mfa_enabled ? 'Enabled' : 'Off'}</td>
          <td>${fmtDate(a.last_login_at)}</td></tr>`).join('')}
      </tbody></table>`;
  } catch (e) {
    document.getElementById('adminsTableWrap').innerHTML = `<div class="empty">${escHtml(e.message)}</div>`;
  }
}

function openCreateAdminModal() {
  document.getElementById('modalBody').innerHTML = `
    <h3>New Administrator</h3>
    <div class="field"><label>Username</label><input id="naUsername"></div>
    <div class="field"><label>Email</label><input id="naEmail" type="email"></div>
    <div class="field"><label>Temporary password</label><input id="naPassword" type="password"></div>
    <div class="hint">12+ chars, upper+lower+digit+symbol.</div>
    <div class="field"><label>Role</label>
      <select id="naRole"><option value="admin">Admin</option><option value="auditor">Auditor (read-only)</option>
        <option value="super_admin">Super Admin</option></select>
    </div>
    <div class="modal-actions">
      <button class="btn-ghost" onclick="closeModal()">Cancel</button>
      <button class="btn" style="width:auto" id="naSubmit">Create</button>
    </div>`;
  document.getElementById('modalBackdrop').classList.add('open');
  document.getElementById('naSubmit').onclick = async () => {
    try {
      const payload = {
        username: document.getElementById('naUsername').value.trim(),
        email: document.getElementById('naEmail').value.trim(),
        password: document.getElementById('naPassword').value,
        role: document.getElementById('naRole').value,
      };
      await api('/api/admin/auth/admins', { method: 'POST', body: payload });
      toast('Administrator created.');
      closeModal();
      loadAdmins();
    } catch (e) {
      toast(e.message, 'err');
    }
  };
}

// ══════════════════════════════════════════════
//  Port Scanner (Phase 2) — real scans only, no demo/fake data
// ══════════════════════════════════════════════
let scannerPollTimer = null;

async function loadScanner() {
  const el = document.getElementById('view-scanner');
  el.innerHTML = `
    <h1>Port Scanner</h1>
    <div class="view-sub">// Real TCP scans against explicitly authorized targets only</div>

    <div class="panel">
      <h2>Authorized targets</h2>
      <div class="hint" style="margin-bottom:10px">Nothing can be scanned until it's added here. Scanning an
        unauthorized target is rejected by the backend, not just hidden by this UI.</div>
      <div class="toolbar" data-requires-write>
        <input id="atPattern" placeholder="IP, CIDR, hostname, or *.domain" style="min-width:220px">
        <select id="atType">
          <option value="ip">IP</option><option value="cidr">CIDR</option>
          <option value="hostname">Hostname</option><option value="wildcard_domain">Wildcard domain</option>
        </select>
        <input id="atNote" placeholder="Note (optional)" style="min-width:160px">
        <button class="btn-ghost" id="atAddBtn">+ Authorize</button>
      </div>
      <div id="atTableWrap"><div class="empty">Loading...</div></div>
    </div>

    <div class="panel">
      <h2>New scan</h2>
      <div data-requires-write>
        <div class="row2">
          <div class="field"><label>Target</label><input id="scTarget" placeholder="e.g. 127.0.0.1 or lab.internal"></div>
          <div class="field"><label>Profile</label>
            <select id="scProfile">
              <option value="quick">Quick — common ports</option>
              <option value="standard">Standard — ports 1-1024</option>
              <option value="extended">Extended — ports 1-8000</option>
              <option value="full">Full TCP scan — all 65,535 ports (slow)</option>
              <option value="custom">Custom</option>
            </select>
          </div>
        </div>
        <div class="hint" id="scFullWarning" style="display:none;color:var(--yellow);margin:6px 0">
          Full scans all 65,535 ports. Can take a few minutes depending on the target; hard-capped at
          15 minutes wall-clock regardless of progress.
        </div>
        <div id="scCustomFields" style="display:none">
          <div class="row2">
            <div class="field"><label>Ports</label><input id="scPorts" placeholder="22,80,443 or 1-1024"></div>
            <div class="field"><label>Timeout (s)</label><input id="scTimeout" type="number" step="0.1" value="1.0"></div>
          </div>
          <div class="field"><label>Concurrency</label><input id="scConcurrency" type="number" value="50"></div>
        </div>
        <div class="row2" style="margin-top:4px">
          <label style="font-size:11px;display:flex;align-items:center;gap:6px"><input type="checkbox" id="scBanner"> Banner grab</label>
          <label style="font-size:11px;display:flex;align-items:center;gap:6px"><input type="checkbox" id="scVersion"> Version detect</label>
        </div>
        <label style="font-size:11px;display:flex;align-items:center;gap:6px;margin-top:8px">
          <input type="checkbox" id="scVuln"> CVE lookup on detected versions (queries NVD — slower)</label>
        <button class="btn" style="width:auto;margin-top:14px" id="scStartBtn">Start Scan</button>
        <span class="hint" id="scError" style="color:var(--red);display:none"></span>
      </div>
    </div>

    <div class="panel">
      <h2>Scan history</h2>
      <div id="scHistoryWrap"><div class="empty">Loading...</div></div>
    </div>

    <div class="panel" id="scDetailPanel" style="display:none">
      <h2>Scan detail <span id="scDetailId" class="hint mono"></span></h2>
      <div id="scDetailWrap"></div>
    </div>

    <div class="panel">
      <h2>Live feed</h2>
      <div class="view-sub" style="margin-bottom:10px">// Real events from your scans — nothing simulated</div>
      <div id="liveFeedWrap"><div class="empty">Loading...</div></div>
    </div>

    <div class="panel">
      <h2>Asset intelligence</h2>
      <div class="view-sub" style="margin-bottom:10px">// Hosts and ports discovered through your own authorized scans</div>
      <div id="assetIntelWrap"><div class="empty">Loading...</div></div>
    </div>`;
  applyRolePermissions();

  document.getElementById('scProfile').onchange = (e) => {
    document.getElementById('scCustomFields').style.display = e.target.value === 'custom' ? 'block' : 'none';
    const warn = document.getElementById('scFullWarning');
    warn.style.display = e.target.value === 'full' ? 'block' : 'none';
  };
  document.getElementById('atAddBtn').onclick = addAuthorizedTarget;
  document.getElementById('scStartBtn').onclick = startScan;

  renderAuthorizedTargets();
  renderScanHistory();
  renderLiveFeed();
  renderAssetIntel();
}

async function renderLiveFeed() {
  const wrap = document.getElementById('liveFeedWrap');
  try {
    const res = await api('/api/v2/phase2/live-feed?limit=30');
    wrap.innerHTML = res.events.length === 0 ? '<div class="empty">No events yet — run a scan to see real activity here.</div>' :
      `<table><thead><tr><th>Time</th><th>Event</th><th>Detail</th></tr></thead><tbody>
        ${res.events.map(e => `<tr>
          <td>${fmtDate(e.timestamp)}</td>
          <td><span class="badge ${e.severity === 'medium' || e.severity === 'high' || e.severity === 'critical' ? 'revoked' : 'active'}">${escHtml(e.type)}</span></td>
          <td>${escHtml(e.message)}${e.scan_id ? ` <button class="btn-ghost" style="padding:2px 8px;font-size:9px" onclick="showScanDetail('${e.scan_id}')">view scan</button>` : ''}</td>
        </tr>`).join('')}
      </tbody></table>`;
  } catch (e) {
    wrap.innerHTML = `<div class="empty">${escHtml(e.message)}</div>`;
  }
}

async function renderAssetIntel() {
  const wrap = document.getElementById('assetIntelWrap');
  try {
    const res = await api('/api/v2/phase2/asset-intel');
    wrap.innerHTML = res.assets.length === 0 ? '<div class="empty">No assets discovered yet.</div>' :
      `<table><thead><tr><th>Host</th><th>Open ports</th><th>Scans</th><th>Last seen</th></tr></thead><tbody>
        ${res.assets.map(a => {
          const ports = Object.entries(a.discovered_ports);
          return `<tr>
            <td>${escHtml(a.host)}</td>
            <td>${ports.length === 0 ? '—' : ports.map(([p, info]) =>
              `<span class="badge active">${p}${info.service ? ' ' + escHtml(info.service) : ''}</span>`).join(' ')}</td>
            <td>${a.scan_count}</td>
            <td>${fmtDate(a.last_seen)}</td>
          </tr>`;
        }).join('')}
      </tbody></table>`;
  } catch (e) {
    wrap.innerHTML = `<div class="empty">${escHtml(e.message)}</div>`;
  }
}

async function renderAuthorizedTargets() {
  const wrap = document.getElementById('atTableWrap');
  try {
    const targets = await api('/api/v2/phase2/authorized-targets');
    wrap.innerHTML = targets.length === 0 ? '<div class="empty">No authorized targets yet.</div>' :
      `<table><thead><tr><th>Pattern</th><th>Type</th><th>Note</th><th>Added</th><th data-requires-write></th></tr></thead><tbody>
        ${targets.map(t => `<tr><td>${escHtml(t.pattern)}</td><td>${escHtml(t.pattern_type)}</td>
          <td>${escHtml(t.note || '')}</td><td>${fmtDate(t.created_at)}</td>
          <td data-requires-write><button class="btn-danger" onclick="removeAuthorizedTarget('${t.id}')">Remove</button></td></tr>`).join('')}
      </tbody></table>`;
    applyRolePermissions();
  } catch (e) {
    wrap.innerHTML = `<div class="empty">${escHtml(e.message)}</div>`;
  }
}

async function addAuthorizedTarget() {
  try {
    const pattern = document.getElementById('atPattern').value.trim();
    const pattern_type = document.getElementById('atType').value;
    const note = document.getElementById('atNote').value.trim();
    if (!pattern) { toast('Enter a pattern first.', 'err'); return; }
    await api('/api/v2/phase2/authorized-targets', { method: 'POST', body: { pattern, pattern_type, note: note || null } });
    toast('Target authorized.');
    document.getElementById('atPattern').value = '';
    document.getElementById('atNote').value = '';
    renderAuthorizedTargets();
  } catch (e) {
    toast(e.message, 'err');
  }
}

async function removeAuthorizedTarget(id) {
  if (!confirm('Remove this authorized target? Scans against it will be rejected afterward.')) return;
  try {
    await api(`/api/v2/phase2/authorized-targets/${id}`, { method: 'DELETE' });
    toast('Removed.');
    renderAuthorizedTargets();
  } catch (e) {
    toast(e.message, 'err');
  }
}

async function startScan() {
  const errEl = document.getElementById('scError');
  errEl.style.display = 'none';
  try {
    const payload = {
      target: document.getElementById('scTarget').value.trim(),
      profile: document.getElementById('scProfile').value,
      banner: document.getElementById('scBanner').checked,
      version_detect: document.getElementById('scVersion').checked,
      vuln_scan: document.getElementById('scVuln').checked,
    };
    if (payload.profile === 'custom') {
      payload.ports = document.getElementById('scPorts').value.trim();
      payload.timeout_seconds = parseFloat(document.getElementById('scTimeout').value || '1.0');
      payload.concurrency = parseInt(document.getElementById('scConcurrency').value || '50', 10);
    }
    if (!payload.target) { toast('Enter a target first.', 'err'); return; }
    const res = await api('/api/v2/phase2/scans', { method: 'POST', body: payload });
    toast('Scan started: ' + res.scan_id);
    renderScanHistory();
    showScanDetail(res.scan_id);
  } catch (e) {
    errEl.textContent = e.message;
    errEl.style.display = 'block';
  }
}

async function renderScanHistory() {
  const wrap = document.getElementById('scHistoryWrap');
  try {
    const res = await api('/api/v2/phase2/scans?page_size=20');
    wrap.innerHTML = res.items.length === 0 ? '<div class="empty">No scans yet.</div>' :
      `<table><thead><tr><th>Target</th><th>Profile</th><th>Status</th><th>Ports tested</th><th>Open</th><th>Started</th><th></th></tr></thead><tbody>
        ${res.items.map(s => `<tr>
          <td>${escHtml(s.target.input)}</td>
          <td>${escHtml(s.scan_configuration.profile)}</td>
          <td><span class="badge ${s.status === 'completed' ? 'active' : s.status === 'failed' ? 'revoked' : s.status === 'cancelled' ? 'disabled' : 'standby'}">${s.status}</span></td>
          <td>${s.summary.ports_tested}/${s.scan_configuration.ports_requested}</td>
          <td>${s.summary.open}</td>
          <td>${s.timing.started_at ? fmtDate(s.timing.started_at) : '—'}</td>
          <td><button class="btn-ghost" onclick="showScanDetail('${s.scan_id}')">View</button></td>
        </tr>`).join('')}
      </tbody></table>`;
  } catch (e) {
    wrap.innerHTML = `<div class="empty">${escHtml(e.message)}</div>`;
  }
}

async function showScanDetail(scanId) {
  const panel = document.getElementById('scDetailPanel');
  panel.style.display = 'block';
  document.getElementById('scDetailId').textContent = scanId;
  if (scannerPollTimer) clearInterval(scannerPollTimer);

  const render = async () => {
    try {
      const s = await api(`/api/v2/phase2/scans/${scanId}`);
      const wrap = document.getElementById('scDetailWrap');
      const isLive = s.status === 'queued' || s.status === 'running';
      wrap.innerHTML = `
        <div class="cards" style="margin-bottom:14px">
          <div class="card"><div class="k">Status</div><div class="v">${s.status}${isLive ? ' <span class="spin"></span>' : ''}</div></div>
          <div class="card"><div class="k">Ports tested</div><div class="v">${s.summary.ports_tested}/${s.scan_configuration.ports_requested}</div></div>
          <div class="card"><div class="k">Open</div><div class="v green">${s.summary.open}</div></div>
          <div class="card"><div class="k">Closed</div><div class="v">${s.summary.closed}</div></div>
          <div class="card"><div class="k">Errors</div><div class="v ${s.summary.errors ? 'red' : ''}">${s.summary.errors}</div></div>
        </div>
        ${isLive ? `<button class="btn-danger" data-requires-write onclick="cancelScan('${scanId}')">Cancel scan</button>` : ''}
        <button class="btn-ghost" onclick="downloadScanJson('${scanId}')">Download JSON</button>
        ${s.errors && s.errors.length ? `<div class="hint" style="color:var(--yellow);margin:10px 0">${s.errors.map(e => escHtml(e.message || JSON.stringify(e))).join('; ')}</div>` : ''}
        <div style="margin-top:14px">
          ${s.results.length === 0 ? '<div class="empty">No results yet.</div>' : `
          <table><thead><tr><th>Host</th><th>Port</th><th>State</th><th>Service</th><th>Banner</th><th>Version</th><th>CVEs</th></tr></thead><tbody>
            ${s.results.filter(r => r.state === 'open').concat(s.results.filter(r => r.state !== 'open')).map(r => `
              <tr><td>${escHtml(r.host)}</td><td>${r.port}</td>
                <td><span class="badge ${r.state === 'open' ? 'active' : r.state === 'closed' ? 'revoked' : 'expired'}">${r.state}</span></td>
                <td>${escHtml(r.service || '—')}</td><td>${escHtml(r.banner || '—')}</td><td>${escHtml(r.version || '—')}</td>
                <td>${(r.vulns || []).map(v => `<span class="badge critical">${escHtml(v.id)} (${v.cvss})</span>`).join(' ') || '—'}</td>
              </tr>`).join('')}
          </tbody></table>`}
        </div>`;
      applyRolePermissions();
      if (!isLive && scannerPollTimer) { clearInterval(scannerPollTimer); scannerPollTimer = null; renderScanHistory(); }
    } catch (e) {
      document.getElementById('scDetailWrap').innerHTML = `<div class="empty">${escHtml(e.message)}</div>`;
    }
  };

  await render();
  scannerPollTimer = setInterval(render, 2000);
}

async function downloadScanJson(scanId) {
  try {
    const data = await api(`/api/v2/phase2/scans/${scanId}/export`);
    const blob = new Blob([JSON.stringify(data, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `scan_${scanId}.json`;
    a.click();
    URL.revokeObjectURL(url);
  } catch (e) {
    toast(e.message, 'err');
  }
}

async function cancelScan(scanId) {
  try {
    await api(`/api/v2/phase2/scans/${scanId}/cancel`, { method: 'POST' });
    toast('Cancellation requested.');
  } catch (e) {
    toast(e.message, 'err');
  }
}

// ══════════════════════════════════════════════
//  Network Proxies (Phase 1) — real connection tests only
// ══════════════════════════════════════════════
async function loadNetProxies() {
  const el = document.getElementById('view-netproxies');
  el.innerHTML = `
    <h1>Network Proxies</h1>
    <div class="view-sub">// Custom HTTP/HTTPS/SOCKS5 proxy configurations for supported features</div>
    <div class="panel" data-requires-write>
      <h2>New proxy</h2>
      <div class="row2">
        <div class="field"><label>Name</label><input id="npName" placeholder="e.g. Lab SOCKS5"></div>
        <div class="field"><label>Protocol</label>
          <select id="npProtocol"><option value="http">HTTP</option><option value="https">HTTPS</option><option value="socks5">SOCKS5</option></select>
        </div>
      </div>
      <div class="row2">
        <div class="field"><label>Host</label><input id="npHost" placeholder="proxy.lab.internal or IP"></div>
        <div class="field"><label>Port</label><input id="npPort" type="number" value="1080"></div>
      </div>
      <div class="row2">
        <div class="field"><label>Username (optional)</label><input id="npUsername"></div>
        <div class="field"><label>Password (optional)</label><input id="npPassword" type="password"></div>
      </div>
      <div class="field"><label>Connection timeout (s)</label><input id="npTimeout" type="number" value="10" style="max-width:120px"></div>
      <div class="hint">Hosts that resolve to loopback, private, link-local, or cloud-metadata addresses are
        rejected unless they're on the Authorized Targets list (Port Scanner → Authorized targets).</div>
      <button class="btn-ghost" id="npCreateBtn" style="margin-top:10px">+ Add Proxy</button>
      <span class="hint" id="npError" style="color:var(--red);display:none"></span>
    </div>
    <div class="panel">
      <h2>Configured proxies</h2>
      <div id="npTableWrap"><div class="empty">Loading...</div></div>
    </div>`;
  applyRolePermissions();
  document.getElementById('npCreateBtn').onclick = createNetProxy;
  renderNetProxies();
}

async function renderNetProxies() {
  const wrap = document.getElementById('npTableWrap');
  try {
    const proxies = await api('/api/v2/network-proxies');
    wrap.innerHTML = proxies.length === 0 ? '<div class="empty">No proxies configured yet.</div>' :
      `<table><thead><tr><th>Name</th><th>Protocol</th><th>Host:Port</th><th>Enabled</th>
        <th>Last test</th><th data-requires-write></th></tr></thead><tbody>
        ${proxies.map(p => `<tr>
          <td>${escHtml(p.name)}</td><td>${escHtml(p.protocol)}</td>
          <td>${escHtml(p.host)}:${p.port}</td>
          <td><span class="badge ${p.enabled ? 'active' : 'disabled'}">${p.enabled ? 'enabled' : 'disabled'}</span></td>
          <td>${p.last_test_at ? `<span class="badge ${p.last_test_success ? 'active' : 'revoked'}">${p.last_test_success ? 'OK' : 'failed'}</span> <span class="hint">${fmtDate(p.last_test_at)}</span>` : '<span class="hint">never tested</span>'}</td>
          <td data-requires-write>
            <button class="btn-ghost" onclick="testNetProxy('${p.id}')">Test</button>
            <button class="btn-danger" onclick="deleteNetProxy('${p.id}')">Delete</button>
          </td>
        </tr>${p.last_test_detail ? `<tr><td colspan="6" class="hint" style="padding-top:0">${escHtml(p.last_test_detail)}</td></tr>` : ''}`).join('')}
      </tbody></table>`;
    applyRolePermissions();
  } catch (e) {
    wrap.innerHTML = `<div class="empty">${escHtml(e.message)}</div>`;
  }
}

async function createNetProxy() {
  const errEl = document.getElementById('npError');
  errEl.style.display = 'none';
  try {
    const payload = {
      name: document.getElementById('npName').value.trim(),
      protocol: document.getElementById('npProtocol').value,
      host: document.getElementById('npHost').value.trim(),
      port: parseInt(document.getElementById('npPort').value, 10),
      username: document.getElementById('npUsername').value.trim() || null,
      password: document.getElementById('npPassword').value || null,
      connection_timeout_seconds: parseInt(document.getElementById('npTimeout').value || '10', 10),
    };
    if (!payload.name || !payload.host) { toast('Name and host are required.', 'err'); return; }
    await api('/api/v2/network-proxies', { method: 'POST', body: payload });
    toast('Proxy added.');
    document.getElementById('npName').value = '';
    document.getElementById('npHost').value = '';
    document.getElementById('npUsername').value = '';
    document.getElementById('npPassword').value = '';
    renderNetProxies();
  } catch (e) {
    errEl.textContent = e.message;
    errEl.style.display = 'block';
  }
}

async function testNetProxy(id) {
  toast('Testing connection...');
  try {
    const res = await api(`/api/v2/network-proxies/${id}/test`, { method: 'POST' });
    toast(res.success ? `Connection OK (${res.elapsed_ms}ms)` : `Failed: ${res.detail}`, res.success ? 'ok' : 'err');
    renderNetProxies();
  } catch (e) {
    toast(e.message, 'err');
  }
}

async function deleteNetProxy(id) {
  if (!confirm('Delete this proxy configuration?')) return;
  try {
    await api(`/api/v2/network-proxies/${id}`, { method: 'DELETE' });
    toast('Deleted.');
    renderNetProxies();
  } catch (e) {
    toast(e.message, 'err');
  }
}

// ══════════════════════════════════════════════
//  Init
// ══════════════════════════════════════════════
checkSession();
