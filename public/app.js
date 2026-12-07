const state = {
  token: sessionStorage.getItem('aegis_token') || '',
  authMode: 'login',
  selectedDomainId: null,
  baseZone: 'aegis.example.net',
};

const els = {
  policyBadge: document.getElementById('policyBadge'),
  logoutBtn: document.getElementById('logoutBtn'),
  toast: document.getElementById('toast'),
  authSection: document.getElementById('authSection'),
  dashboardSection: document.getElementById('dashboardSection'),
  tabLogin: document.getElementById('tabLogin'),
  tabRegister: document.getElementById('tabRegister'),
  authForm: document.getElementById('authForm'),
  authEmail: document.getElementById('authEmail'),
  authPassword: document.getElementById('authPassword'),
  authSubmitBtn: document.getElementById('authSubmitBtn'),
  claimSubdomainForm: document.getElementById('claimSubdomainForm'),
  subdomainLabel: document.getElementById('subdomainLabel'),
  baseZoneSuffix: document.getElementById('baseZoneSuffix'),
  registerCustomForm: document.getElementById('registerCustomForm'),
  customFqdn: document.getElementById('customFqdn'),
  refreshDomainsBtn: document.getElementById('refreshDomainsBtn'),
  domainsList: document.getElementById('domainsList'),
  domainEmptyState: document.getElementById('domainEmptyState'),
  domainInspector: document.getElementById('domainInspector'),
  inspectorFqdn: document.getElementById('inspectorFqdn'),
  inspectorBadges: document.getElementById('inspectorBadges'),
  exportZoneBtn: document.getElementById('exportZoneBtn'),
  renewTlsBtn: document.getElementById('renewTlsBtn'),
  deleteDomainBtn: document.getElementById('deleteDomainBtn'),
  challengeBox: document.getElementById('challengeBox'),
  challengeName: document.getElementById('challengeName'),
  challengeToken: document.getElementById('challengeToken'),
  verifyDomainBtn: document.getElementById('verifyDomainBtn'),
  rotateChallengeBtn: document.getElementById('rotateChallengeBtn'),
  addRecordForm: document.getElementById('addRecordForm'),
  recType: document.getElementById('recType'),
  recName: document.getElementById('recName'),
  recValue: document.getElementById('recValue'),
  recTtl: document.getElementById('recTtl'),
  recPriority: document.getElementById('recPriority'),
  recordsTbody: document.getElementById('recordsTbody'),
  zonePreview: document.getElementById('zonePreview'),
  createKeyForm: document.getElementById('createKeyForm'),
  keyName: document.getElementById('keyName'),
  newKeyBanner: document.getElementById('newKeyBanner'),
  newKeySecret: document.getElementById('newKeySecret'),
  keysList: document.getElementById('keysList'),
  refreshAuditBtn: document.getElementById('refreshAuditBtn'),
  auditList: document.getElementById('auditList'),
};

function showToast(msg, kind = 'ok') {
  els.toast.textContent = msg;
  els.toast.className = `toast ${kind}`;
  els.toast.classList.remove('hidden');
}

function clearToast() {
  els.toast.classList.add('hidden');
}

async function api(path, options = {}) {
  const headers = { ...(options.headers || {}) };
  if (options.body && !headers['Content-Type']) {
    headers['Content-Type'] = 'application/json';
  }
  if (state.token) {
    headers['Authorization'] = `Bearer ${state.token}`;
  }

  const res = await fetch(path, { ...options, headers });
  const contentType = res.headers.get('content-type') || '';
  const data = contentType.includes('application/json')
    ? await res.json()
    : await res.text();

  if (!res.ok) {
    const message =
      typeof data === 'object' && data !== null && data.message
        ? data.message
        : `Request failed (${res.status})`;
    const err = new Error(message);
    err.status = res.status;
    err.data = data;
    throw err;
  }
  return data;
}

function makeBadge(text, variant = 'neutral') {
  const span = document.createElement('span');
  span.className = `badge badge-${variant}`;
  span.textContent = text;
  return span;
}

function setAuthMode(mode) {
  state.authMode = mode;
  els.tabLogin.classList.toggle('active', mode === 'login');
  els.tabRegister.classList.toggle('active', mode === 'register');
  els.authSubmitBtn.textContent = mode === 'login' ? 'Sign In' : 'Create Account';
}

function updateRecordPlaceholders() {
  const type = els.recType.value;
  els.recPriority.classList.toggle('hidden', type !== 'MX');
  const map = {
    A: 'Public IPv4 (e.g. 93.184.216.34)',
    AAAA: 'Public IPv6 (e.g. 2606:2800:220:1:248:1893:25c8:1946)',
    CNAME: 'Target hostname (e.g. edge.example.net)',
    TXT: 'TXT value (e.g. v=spf1 -all)',
    MX: 'Mail host (e.g. mail.example.net)',
    CAA: '0 issue "letsencrypt.org"',
  };
  els.recValue.placeholder = map[type] || 'Value';
}

async function loadHealth() {
  try {
    const info = await api('/health');
    state.baseZone = info.baseZone;
    els.baseZoneSuffix.textContent = `.${info.baseZone}`;
    const ssrf = info.securityPolicy.ssrfProtection ? 'SSRF Guard ON' : 'SSRF Guard OFF';
    els.policyBadge.textContent = `Zone: ${info.baseZone} · ${ssrf}`;
    els.policyBadge.className = 'badge badge-ok';
  } catch {
    els.policyBadge.textContent = 'Health check unavailable';
    els.policyBadge.className = 'badge badge-warn';
  }
}

async function refreshAll() {
  await Promise.all([loadDomains(), loadKeys(), loadAudit()]);
}

async function loadDomains() {
  const data = await api('/api/domains');
  els.domainsList.textContent = '';

  if (data.domains.length === 0) {
    const empty = document.createElement('p');
    empty.className = 'muted small';
    empty.textContent = 'No domains yet. Claim a subdomain or connect a custom domain.';
    els.domainsList.appendChild(empty);
    els.domainInspector.classList.add('hidden');
    els.domainEmptyState.classList.remove('hidden');
    return;
  }

  for (const d of data.domains) {
    const btn = document.createElement('button');
    btn.type = 'button';
    btn.className = `domain-item${d.id === state.selectedDomainId ? ' active' : ''}`;

    const fqdnEl = document.createElement('div');
    fqdnEl.className = 'domain-item-fqdn';
    fqdnEl.textContent = d.fqdn;

    const badges = document.createElement('div');
    badges.className = 'badges-row';
    badges.appendChild(makeBadge(d.status, d.status === 'active' ? 'ok' : 'warn'));
    badges.appendChild(
      makeBadge(`TLS: ${d.tls_status}`, d.tls_status === 'issued' ? 'ok' : 'neutral')
    );

    btn.appendChild(fqdnEl);
    btn.appendChild(badges);
    btn.addEventListener('click', () => selectDomain(d.id));
    els.domainsList.appendChild(btn);
  }

  if (state.selectedDomainId) {
    const stillExists = data.domains.some((d) => d.id === state.selectedDomainId);
    if (stillExists) {
      await selectDomain(state.selectedDomainId);
      return;
    }
  }
  await selectDomain(data.domains[0].id);
}

async function selectDomain(domainId) {
  state.selectedDomainId = domainId;
  els.zonePreview.classList.add('hidden');
  const data = await api(`/api/domains/${domainId}`);
  const { domain, records, challenge } = data;

  els.domainEmptyState.classList.add('hidden');
  els.domainInspector.classList.remove('hidden');
  els.inspectorFqdn.textContent = domain.fqdn;

  els.inspectorBadges.textContent = '';
  els.inspectorBadges.appendChild(
    makeBadge(domain.status, domain.status === 'active' ? 'ok' : 'warn')
  );
  els.inspectorBadges.appendChild(
    makeBadge(
      `DNSSEC: ${domain.dnssec_status}`,
      domain.dnssec_verified ? 'ok' : 'neutral'
    )
  );
  els.inspectorBadges.appendChild(
    makeBadge(
      `CAA: ${domain.caa_compliant ? 'compliant' : 'review'}`,
      domain.caa_compliant ? 'ok' : 'warn'
    )
  );
  els.inspectorBadges.appendChild(
    makeBadge(
      `TLS: ${domain.tls_status}`,
      domain.tls_status === 'issued' ? 'ok' : 'neutral'
    )
  );

  if (domain.kind === 'custom_domain' && domain.status === 'pending_verification' && challenge) {
    els.challengeBox.classList.remove('hidden');
    els.challengeName.textContent = challenge.record_name;
    els.challengeToken.textContent = challenge.token;
  } else {
    els.challengeBox.classList.add('hidden');
  }

  els.recordsTbody.textContent = '';
  if (records.length === 0) {
    const tr = document.createElement('tr');
    const td = document.createElement('td');
    td.colSpan = 5;
    td.className = 'muted';
    td.textContent = 'No DNS records configured yet.';
    tr.appendChild(td);
    els.recordsTbody.appendChild(tr);
  } else {
    for (const rec of records) {
      const tr = document.createElement('tr');
      const cols = [
        rec.type,
        rec.name,
        rec.priority !== null ? `${rec.priority} ${rec.value}` : rec.value,
        String(rec.ttl),
      ];
      for (const val of cols) {
        const td = document.createElement('td');
        td.textContent = val;
        tr.appendChild(td);
      }
      const actionTd = document.createElement('td');
      const delBtn = document.createElement('button');
      delBtn.type = 'button';
      delBtn.className = 'btn btn-danger btn-sm';
      delBtn.textContent = 'Delete';
      delBtn.addEventListener('click', async () => {
        try {
          await api(`/api/domains/${domain.id}/records/${rec.id}`, { method: 'DELETE' });
          showToast('DNS record deleted.');
          await selectDomain(domain.id);
          await loadAudit();
        } catch (err) {
          showToast(err.message, 'error');
        }
      });
      actionTd.appendChild(delBtn);
      tr.appendChild(actionTd);
      els.recordsTbody.appendChild(tr);
    }
  }
}

async function loadKeys() {
  const data = await api('/api/keys');
  els.keysList.textContent = '';
  if (data.keys.length === 0) {
    const p = document.createElement('p');
    p.className = 'muted small';
    p.textContent = 'No API keys created.';
    els.keysList.appendChild(p);
    return;
  }
  for (const k of data.keys) {
    const row = document.createElement('div');
    row.className = 'key-item';
    const info = document.createElement('div');
    const title = document.createElement('strong');
    title.textContent = k.name;
    const prefix = document.createElement('div');
    prefix.className = 'muted small';
    prefix.textContent = `${k.key_prefix}... · ${k.revoked_at ? 'Revoked' : 'Active'}`;
    info.appendChild(title);
    info.appendChild(prefix);
    row.appendChild(info);

    if (!k.revoked_at) {
      const btn = document.createElement('button');
      btn.type = 'button';
      btn.className = 'btn btn-danger btn-sm';
      btn.textContent = 'Revoke';
      btn.addEventListener('click', async () => {
        await api(`/api/keys/${k.id}`, { method: 'DELETE' });
        showToast('API key revoked.');
        await loadKeys();
        await loadAudit();
      });
      row.appendChild(btn);
    }
    els.keysList.appendChild(row);
  }
}

async function loadAudit() {
  const data = await api('/api/audit?limit=30');
  els.auditList.textContent = '';
  for (const entry of data.logs) {
    const row = document.createElement('div');
    row.className = 'audit-item';
    const left = document.createElement('div');
    const act = document.createElement('strong');
    act.textContent = entry.action;
    const ts = document.createElement('div');
    ts.className = 'muted small';
    ts.textContent = `${entry.created_at} · ${entry.ip_address}`;
    left.appendChild(act);
    left.appendChild(ts);

    row.appendChild(left);
    row.appendChild(
      makeBadge(entry.outcome, entry.outcome === 'success' ? 'ok' : 'warn')
    );
    els.auditList.appendChild(row);
  }
}

function enterDashboard() {
  els.authSection.classList.add('hidden');
  els.dashboardSection.classList.remove('hidden');
  els.logoutBtn.classList.remove('hidden');
}

function enterAuth() {
  state.token = '';
  state.selectedDomainId = null;
  sessionStorage.removeItem('aegis_token');
  els.dashboardSection.classList.add('hidden');
  els.logoutBtn.classList.add('hidden');
  els.authSection.classList.remove('hidden');
}

// Event bindings
els.tabLogin.addEventListener('click', () => setAuthMode('login'));
els.tabRegister.addEventListener('click', () => setAuthMode('register'));
els.recType.addEventListener('change', updateRecordPlaceholders);

els.authForm.addEventListener('submit', async (e) => {
  e.preventDefault();
  clearToast();
  try {
    const endpoint = state.authMode === 'login' ? '/api/auth/login' : '/api/auth/register';
    const data = await api(endpoint, {
      method: 'POST',
      body: JSON.stringify({
        email: els.authEmail.value,
        password: els.authPassword.value,
      }),
    });
    state.token = data.token;
    sessionStorage.setItem('aegis_token', data.token);
    enterDashboard();
    await refreshAll();
    showToast(`Signed in as ${data.user.email}`);
  } catch (err) {
    showToast(err.message, 'error');
  }
});

els.logoutBtn.addEventListener('click', () => {
  enterAuth();
  showToast('Signed out.');
});

els.claimSubdomainForm.addEventListener('submit', async (e) => {
  e.preventDefault();
  clearToast();
  try {
    const res = await api('/api/domains/subdomain', {
      method: 'POST',
      body: JSON.stringify({ label: els.subdomainLabel.value }),
    });
    els.subdomainLabel.value = '';
    state.selectedDomainId = res.domain.id;
    await refreshAll();
    showToast(`Claimed ${res.domain.fqdn} with automatic CAA & TLS.`);
  } catch (err) {
    showToast(err.message, 'error');
  }
});

els.registerCustomForm.addEventListener('submit', async (e) => {
  e.preventDefault();
  clearToast();
  try {
    const res = await api('/api/domains/custom', {
      method: 'POST',
      body: JSON.stringify({ fqdn: els.customFqdn.value }),
    });
    els.customFqdn.value = '';
    state.selectedDomainId = res.domain.id;
    await refreshAll();
    showToast(`Registered ${res.domain.fqdn}. Publish the TXT challenge to verify.`);
  } catch (err) {
    showToast(err.message, 'error');
  }
});

els.verifyDomainBtn.addEventListener('click', async () => {
  if (!state.selectedDomainId) return;
  try {
    const res = await api(`/api/domains/${state.selectedDomainId}/verify`, { method: 'POST' });
    await refreshAll();
    showToast(`Verified ${res.domain.fqdn}!`);
  } catch (err) {
    showToast(err.message, 'error');
  }
});

els.rotateChallengeBtn.addEventListener('click', async () => {
  if (!state.selectedDomainId) return;
  try {
    await api(`/api/domains/${state.selectedDomainId}/challenge/rotate`, { method: 'POST' });
    await selectDomain(state.selectedDomainId);
    showToast('Verification challenge token rotated.');
  } catch (err) {
    showToast(err.message, 'error');
  }
});

els.addRecordForm.addEventListener('submit', async (e) => {
  e.preventDefault();
  if (!state.selectedDomainId) return;
  try {
    const payload = {
      type: els.recType.value,
      name: els.recName.value,
      value: els.recValue.value,
      ttl: Number(els.recTtl.value),
    };
    if (els.recType.value === 'MX' && els.recPriority.value) {
      payload.priority = Number(els.recPriority.value);
    }
    await api(`/api/domains/${state.selectedDomainId}/records`, {
      method: 'POST',
      body: JSON.stringify(payload),
    });
    els.recValue.value = '';
    await selectDomain(state.selectedDomainId);
    await loadAudit();
    showToast('DNS record added.');
  } catch (err) {
    showToast(err.message, 'error');
  }
});

els.exportZoneBtn.addEventListener('click', async () => {
  if (!state.selectedDomainId) return;
  try {
    const zoneText = await api(`/api/domains/${state.selectedDomainId}/zone`);
    els.zonePreview.textContent = zoneText;
    els.zonePreview.classList.remove('hidden');
  } catch (err) {
    showToast(err.message, 'error');
  }
});

els.renewTlsBtn.addEventListener('click', async () => {
  if (!state.selectedDomainId) return;
  try {
    const res = await api(`/api/domains/${state.selectedDomainId}/tls/renew`, {
      method: 'POST',
    });
    await selectDomain(state.selectedDomainId);
    showToast(`TLS certificate issued via ${res.issuer}`);
  } catch (err) {
    showToast(err.message, 'error');
  }
});

els.deleteDomainBtn.addEventListener('click', async () => {
  if (!state.selectedDomainId) return;
  try {
    await api(`/api/domains/${state.selectedDomainId}`, { method: 'DELETE' });
    state.selectedDomainId = null;
    await refreshAll();
    showToast('Domain deleted.');
  } catch (err) {
    showToast(err.message, 'error');
  }
});

els.createKeyForm.addEventListener('submit', async (e) => {
  e.preventDefault();
  try {
    const res = await api('/api/keys', {
      method: 'POST',
      body: JSON.stringify({ name: els.keyName.value }),
    });
    els.keyName.value = '';
    els.newKeySecret.textContent = res.secretKey;
    els.newKeyBanner.classList.remove('hidden');
    await loadKeys();
    await loadAudit();
  } catch (err) {
    showToast(err.message, 'error');
  }
});

els.refreshDomainsBtn.addEventListener('click', () => {
  void loadDomains();
});
els.refreshAuditBtn.addEventListener('click', () => {
  void loadAudit();
});

async function init() {
  updateRecordPlaceholders();
  await loadHealth();
  if (state.token) {
    try {
      await api('/api/auth/me');
      enterDashboard();
      await refreshAll();
    } catch {
      enterAuth();
    }
  }
}

void init();
