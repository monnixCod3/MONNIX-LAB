let curJob = null, csrf = '', refreshTimer = null, shellOn = false, hist = [], hi = 0;
const $ = s => document.querySelector(s);
const out = () => $('#output');
const CMDS = ['help','status','ip','memory','disk','whoami','audit','scan','headers','tls','dns','clear','tcp','tcping','nmap','os','jobs','job','kill','scope','tools','whois','subfinder','dnsx','httpx','katana','nuclei','ffuf','waybackurls','gau','sqlmap','arjun'];

function show(id) { $('#login').classList.toggle('hidden', id !== 'login'); $('#app').classList.toggle('hidden', id === 'login'); }
async function api(path, opts = {}) {
  opts.headers = { ...(opts.headers || {}), 'Content-Type': 'application/json' };
  if (csrf && opts.method && opts.method !== 'GET') opts.headers['X-CSRF-Token'] = csrf;
  const res = await fetch(path, opts);
  if (res.status === 401) { show('login'); throw new Error('Session expired'); }
  return res.json();
}
function safe(s) { return String(s).replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c])); }
function duration(s) { const d = Math.floor(s / 86400), h = Math.floor(s % 86400 / 3600), m = Math.floor(s % 3600 / 60); return d ? `${d}d ${h}h ${m}m` : `${h}h ${m}m`; }

function print(text, cls) {
  const o = out();
  String(text).split('\n').forEach(l => {
    const d = document.createElement('div');
    d.textContent = l || '\u00a0';
    const m = l.match(/^\[(PASS|WARN|FAIL|INFO)\]/);
    d.className = cls || (m ? (m[1] === 'INFO' ? 'note' : m[1].toLowerCase()) : '');
    o.appendChild(d);
  });
  o.scrollTop = o.scrollHeight;
}

async function refresh() {
  try {
    const d = await api('/api/status');
    $('#os').textContent = d.os + ' / ' + d.arch;
    $('#arch').textContent = d.python;
    $('#uptime').textContent = duration(d.uptime_seconds);
    $('#memory').textContent = d.rss_mb + ' MB';
    $('#nmapv').textContent = d.nmap ? 'v' + d.nmap : 'missing';
    $('#ips').innerHTML = (d.lan_ips || []).map(ip => `<span>${safe(ip)}</span>`).join('') || '<span>Loopback only / no LAN IP found</span>';
    if (d.shell_enabled !== shellOn) {
      shellOn = d.shell_enabled;
      $('#termNote').textContent = shellOn ? 'Shell ENABLED (localhost only): prefix commands with !  e.g. !ls -la' : 'Built-in security checks · no arbitrary shell';
    }
  } catch {}
}
function startRefresh() { clearInterval(refreshTimer); refreshTimer = setInterval(refresh, 4000); }

async function follow(id) {
  let from = 0; curJob = id;
  try {
    for (;;) {
      const r = await api('/api/job?id=' + id + '&from=' + from);
      if (r.output) print(r.output);
      from = r.next;
      if (r.done) return;
      await new Promise(ok => setTimeout(ok, 1000));
    }
  } finally { if (curJob === id) curJob = null; }
}
async function runCommand(cmd) {
  cmd = cmd.trim();
  if (!cmd) return;
  hist.push(cmd); hi = hist.length;
  print('monnix> ' + cmd, 'cmd');
  if (cmd.toLowerCase() === 'clear') { out().textContent = ''; return; }
  print('… running', 'cmd');
  const o = out(); const pending = o.lastChild;
  try {
    const r = await api('/api/console', { method: 'POST', body: JSON.stringify({ command: cmd }) });
    pending.remove();
    if (r.output) print(r.output);
    if (shellOn && r.cwd) $('#prompt').textContent = r.cwd.split('/').pop() + '$';
    if (r.job) await follow(r.job);
  } catch { pending.remove(); print('Request error', 'fail'); }
}

$('#loginForm').addEventListener('submit', async e => {
  e.preventDefault(); $('#loginError').textContent = '';
  try {
    const r = await api('/api/login', { method: 'POST', body: JSON.stringify({ password: $('#password').value }) });
    if (!r.ok) throw Error(r.error || 'Login failed');
    csrf = r.csrf; $('#password').value = ''; show('app'); await refresh(); startRefresh();
  } catch (err) { $('#loginError').textContent = err.message; }
});
document.querySelectorAll('[data-page]').forEach(b => b.addEventListener('click', () => {
  document.querySelectorAll('.page').forEach(p => p.classList.add('hidden'));
  $('#' + b.dataset.page).classList.remove('hidden');
  document.querySelectorAll('[data-page]').forEach(x => x.classList.remove('active'));
  b.classList.add('active');
  if (b.dataset.page === 'console') $('#command').focus();
}));
document.querySelectorAll('.quick button').forEach(b => b.addEventListener('click', () => {
  if (b.dataset.run) runCommand(b.dataset.run);
  else { $('#command').value = b.dataset.fill; $('#command').focus(); }
}));
$('#cmdForm').addEventListener('submit', e => { e.preventDefault(); const v = $('#command').value; $('#command').value = ''; runCommand(v); });
$('#command').addEventListener('keydown', e => {
  const i = $('#command');
  if (e.key === 'ArrowUp') { e.preventDefault(); if (hi > 0) i.value = hist[--hi]; }
  else if (e.key === 'ArrowDown') { e.preventDefault(); i.value = hi < hist.length - 1 ? hist[++hi] : (hi = hist.length, ''); }
  else if (e.key === 'Tab') { e.preventDefault(); const m = CMDS.filter(c => c.startsWith(i.value)); if (m.length === 1) i.value = m[0] + ' '; }
  else if (e.key === 'c' && e.ctrlKey && curJob) { e.preventDefault(); api('/api/console', { method: 'POST', body: JSON.stringify({ command: 'kill ' + curJob }) }).then(r => print('^C ' + (r.output || ''), 'cmd')); }
  else if (e.key === 'l' && e.ctrlKey) { e.preventDefault(); out().textContent = ''; }
});
$('#logout').addEventListener('click', async () => {
  try { await api('/api/logout', { method: 'POST', body: '{}' }); } catch {}
  csrf = ''; clearInterval(refreshTimer); show('login');
});
setInterval(() => $('#clock').textContent = new Date().toLocaleTimeString(), 1000);
print('MONNIX LAB v9 · type help, tools, nmap presets, or press TCP / Smart Scan');
show('login');
