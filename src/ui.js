export const MANIFEST_JSON = JSON.stringify({
  name: "Muse Squad Hub",
  short_name: "MuseHub",
  description: "Multi-agent orchestrator for Meta Muse, Instinct, and Gemini API",
  start_url: "/",
  display: "standalone",
  background_color: "#0e0e0e",
  theme_color: "#8B5CF6",
  orientation: "portrait",
  icons: [
    { src: "/icon.svg", sizes: "192x192 512x512", type: "image/svg+xml", purpose: "any maskable" }
  ]
}, null, 2);

export const ICON_SVG = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 512 512">
  <rect width="512" height="512" rx="112" fill="#0e0e0e"/>
  <rect x="44" y="44" width="424" height="424" rx="88" fill="#16161a" stroke="#8B5CF6" stroke-width="14"/>
  <circle cx="256" cy="180" r="54" fill="#8B5CF6"/>
  <circle cx="152" cy="336" r="40" fill="#10B981"/>
  <circle cx="360" cy="336" r="40" fill="#F59E0B"/>
  <line x1="226" y1="224" x2="174" y2="300" stroke="#8B5CF6" stroke-width="14" stroke-linecap="round"/>
  <line x1="286" y1="224" x2="338" y2="300" stroke="#8B5CF6" stroke-width="14" stroke-linecap="round"/>
</svg>`;

export const SW_JS = `
const CACHE = 'muse-hub-v1';
self.addEventListener('install', (e) => {
  e.waitUntil(caches.open(CACHE).then(c => c.addAll(['/', '/manifest.json', '/icon.svg'])));
  self.skipWaiting();
});
self.addEventListener('fetch', (e) => {
  if (e.request.url.includes('/api/') || e.request.url.includes('/ping/')) return;
  e.respondWith(fetch(e.request).catch(() => caches.match(e.request)));
});
`;

export const APP_HTML = `<!DOCTYPE html>
<html lang="ar" dir="rtl">
<head>
<meta charset="UTF-8" />
<meta name="viewport" content="width=device-width, initial-scale=1, maximum-scale=1, user-scalable=no" />
<meta name="theme-color" content="#0e0e0e" />
<link rel="manifest" href="/manifest.json" />
<link rel="icon" href="/icon.svg" type="image/svg+xml" />
<title>Muse Squad Hub</title>
<style>
  :root {
    --bg: #0e0e0e; --card: #16161a; --border: #27272a;
    --accent: #8B5CF6; --accent-glow: rgba(139,92,246,0.28);
    --green: #10B981; --amber: #F59E0B; --red: #EF4444;
    --text: #f4f4f5; --muted: #a1a1aa;
  }
  * { box-sizing: border-box; -webkit-tap-highlight-color: transparent; }
  body { margin: 0; font-family: system-ui, -apple-system, 'Segoe UI', Roboto, sans-serif; background: var(--bg); color: var(--text); padding-bottom: 84px; }
  .topbar { position: sticky; top: 0; z-index: 20; background: rgba(14,14,14,0.92); backdrop-filter: blur(12px); border-bottom: 1px solid var(--border); padding: 14px 16px; display: flex; align-items: center; justify-content: space-between; gap: 10px; }
  .brand { font-size: 18px; font-weight: 800; letter-spacing: -0.3px; display: flex; align-items: center; gap: 8px; }
  .pill { font-size: 11px; padding: 4px 10px; border-radius: 999px; font-weight: 600; display: inline-flex; align-items: center; gap: 5px; }
  .pill-green { background: rgba(16,185,129,0.14); color: var(--green); border: 1px solid rgba(16,185,129,0.3); }
  .pill-purple { background: rgba(139,92,246,0.16); color: #c4b5fd; border: 1px solid rgba(139,92,246,0.35); }
  .pill-amber { background: rgba(245,158,11,0.15); color: var(--amber); border: 1px solid rgba(245,158,11,0.35); }
  .pill-gray { background: #202026; color: var(--muted); border: 1px solid var(--border); }
  .container { padding: 14px 16px; max-width: 720px; margin: 0 auto; }
  .card { background: var(--card); border: 1px solid var(--border); border-radius: 15px; padding: 14px; margin-bottom: 12px; transition: border-color .15s; }
  .card:active { border-color: var(--accent); }
  .card-row { display: flex; justify-content: space-between; align-items: center; gap: 8px; }
  .title { font-weight: 700; font-size: 15px; }
  .sub { font-size: 12px; color: var(--muted); margin-top: 4px; }
  .btn { border: none; border-radius: 12px; padding: 11px 16px; font-weight: 700; font-size: 14px; cursor: pointer; display: inline-flex; align-items: center; justify-content: center; gap: 6px; transition: opacity .15s; }
  .btn-primary { background: var(--accent); color: #fff; box-shadow: 0 4px 18px var(--accent-glow); width: 100%; }
  .btn-sec { background: #22222a; color: var(--text); border: 1px solid var(--border); }
  .btn-sm { padding: 6px 10px; font-size: 12px; border-radius: 9px; }
  .fab { position: fixed; bottom: 84px; left: 18px; z-index: 25; background: var(--accent); color: #fff; border: none; border-radius: 999px; padding: 13px 18px; font-weight: 800; font-size: 14px; box-shadow: 0 6px 24px var(--accent-glow); cursor: pointer; }
  .bottom-nav { position: fixed; bottom: 0; left: 0; right: 0; height: 68px; background: #121216; border-top: 1px solid var(--border); display: grid; grid-template-columns: repeat(4, 1fr); z-index: 30; }
  .nav-btn { background: none; border: none; color: var(--muted); font-size: 11px; font-weight: 600; display: flex; flex-direction: column; align-items: center; justify-content: center; gap: 4px; cursor: pointer; }
  .nav-btn.active { color: var(--accent); }
  input, select, textarea { width: 100%; background: #0e0e11; color: var(--text); border: 1px solid var(--border); border-radius: 11px; padding: 10px 12px; font-size: 14px; margin-top: 6px; font-family: inherit; }
  label { display: block; font-size: 12px; color: var(--muted); margin-top: 10px; font-weight: 600; }
  .chips { display: flex; flex-wrap: wrap; gap: 6px; margin-top: 8px; }
  .chip { padding: 6px 11px; border-radius: 999px; background: #1e1e25; border: 1px solid var(--border); font-size: 12px; cursor: pointer; color: var(--muted); }
  .chip.on { background: var(--accent); color: #fff; border-color: var(--accent); }
  .view { display: none; }
  .view.active { display: block; }
  /* Chat Workspace */
  .chat-wrap { display: flex; flex-direction: column; gap: 10px; padding-bottom: 110px; }
  .bubble { padding: 12px 14px; border-radius: 15px; max-width: 92%; line-height: 1.6; font-size: 14px; white-space: pre-wrap; word-break: break-word; }
  .bubble-user { background: var(--accent); color: #fff; align-self: flex-start; border-bottom-right-radius: 4px; }
  .bubble-agent { background: var(--card); border: 1px solid var(--border); align-self: flex-end; width: 100%; }
  .code-box { background: #09090c; border: 1px solid #2a2a35; border-radius: 10px; padding: 10px; margin: 8px 0; overflow-x: auto; font-family: ui-monospace, monospace; font-size: 12px; direction: ltr; text-align: left; position: relative; }
  .copy-mini { position: absolute; top: 6px; right: 6px; background: #272732; color: #fff; border: none; border-radius: 6px; padding: 3px 8px; font-size: 11px; cursor: pointer; }
  .composer { position: fixed; bottom: 68px; left: 0; right: 0; background: #121216; border-top: 1px solid var(--border); padding: 10px 12px; z-index: 28; }
  .composer-row { display: flex; gap: 8px; align-items: center; max-width: 720px; margin: 0 auto; }
  .icon-btn { width: 42px; height: 42px; border-radius: 12px; border: 1px solid var(--border); background: #1b1b22; color: var(--text); font-size: 18px; display: flex; align-items: center; justify-content: center; cursor: pointer; flex-shrink: 0; }
  .icon-btn.rec { background: var(--red); border-color: var(--red); animation: pulse 1s infinite; }
  @keyframes pulse { 0%,100%{opacity:1} 50%{opacity:.55} }
  .modal-bg { position: fixed; inset: 0; background: rgba(0,0,0,0.75); z-index: 50; display: none; align-items: flex-end; justify-content: center; }
  .modal-bg.open { display: flex; }
  .modal { background: #141418; border-top: 1px solid var(--border); border-radius: 20px 20px 0 0; width: 100%; max-width: 720px; max-height: 88vh; overflow-y: auto; padding: 18px 16px 28px; }
  .toast { position: fixed; top: 70px; left: 50%; transform: translateX(-50%); background: #22222c; border: 1px solid var(--accent); color: #fff; padding: 9px 16px; border-radius: 999px; font-size: 13px; z-index: 99; display: none; }
  .media-thumb { max-width: 100%; border-radius: 10px; margin-top: 8px; border: 1px solid var(--border); }
</style>
</head>
<body>
<div class="topbar">
  <div class="brand">⚡ Muse Squad Hub</div>
  <span class="pill pill-green">● 0-Token Hooks</span>
</div>

<div id="toast" class="toast"></div>

<!-- VIEW 1: GROUPS HUB -->
<div id="view-groups" class="view active container">
  <div id="groups-list"></div>
  <button class="fab" onclick="openGroupModal()">+ جروب جديد</button>
</div>

<!-- VIEW 1B: GROUP CHAT WORKSPACE -->
<div id="view-chat" class="view container">
  <div class="card-row" style="margin-bottom:10px;">
    <button class="btn btn-sec btn-sm" onclick="switchTab('groups')">← رجوع</button>
    <div style="text-align:center;">
      <div id="chat-title" class="title"></div>
      <div id="chat-sub" class="sub"></div>
    </div>
    <button class="btn btn-sec btn-sm" onclick="loadGroupFeed()">تحديث</button>
  </div>
  <div class="chips" id="target-chips" style="margin-bottom:10px;"></div>
  <div id="chat-tasks"></div>
  <div id="chat-messages" class="chat-wrap"></div>

  <div class="composer">
    <div id="attach-preview" class="sub" style="max-width:720px;margin:0 auto 6px;display:none;"></div>
    <div class="composer-row">
      <input type="file" id="file-input" style="display:none" onchange="handleFileUpload(event)" />
      <button class="icon-btn" title="إرفاق ملف/صورة/فيديو" onclick="document.getElementById('file-input').click()">📎</button>
      <button class="icon-btn" id="mic-btn" title="تسجيل فويس (تفريغ بـ Gemini)" onclick="toggleVoice()">🎤</button>
      <input id="msg-input" placeholder="اكتب أمرك للقائد أو للوكلاء المحددين..." style="margin:0;flex:1;" />
      <button class="icon-btn" style="background:var(--accent);border-color:var(--accent);" onclick="sendMessage()">➤</button>
    </div>
  </div>
</div>

<!-- VIEW 2: ALL TASKS -->
<div id="view-tasks" class="view container">
  <div class="card-row" style="margin-bottom:10px;">
    <div class="title">كل المهام الجارية والمنتهية</div>
    <button class="btn btn-sec btn-sm" onclick="loadTasks()">تحديث</button>
  </div>
  <div id="tasks-list"></div>
</div>

<!-- VIEW 3: ACCOUNTS (MUSE + INSTINCT + MULTI-GEMINI) -->
<div id="view-accounts" class="view container">
  <div class="card">
    <div class="card-row">
      <div class="title">🤖 حسابات Muse و Instinct</div>
      <button class="btn btn-sec btn-sm" onclick="openAgentModal()">+ إضافة حساب</button>
    </div>
    <div id="agents-list" style="margin-top:10px;"></div>
  </div>
  <div class="card">
    <div class="card-row">
      <div class="title">✨ مفاتيح Gemini API (متعددة)</div>
      <button class="btn btn-sec btn-sm" onclick="openGeminiModal()">+ إضافة مفتاح</button>
    </div>
    <div id="gemini-list" style="margin-top:10px;"></div>
  </div>
</div>

<!-- VIEW 4: PROMPTS & SETTINGS -->
<div id="view-settings" class="view container">
  <div class="card">
    <div class="title">🔐 إعدادات التطبيق</div>
    <label>رمز حماية التطبيق (Admin PIN - اختياري)</label>
    <input id="admin-pin-input" type="password" placeholder="أدخل PIN لو مفعّل في Cloudflare" />
    <button class="btn btn-primary" style="margin-top:10px;" onclick="savePin()">حفظ الـ PIN</button>
    <div class="sub" style="margin-top:10px;">رابط السيرفر الحالي: <b id="base-url-text"></b></div>
  </div>
  <div class="card">
    <div class="title">📋 مكتبة البرومبتات الجاهزة للنسخ</div>
    <div id="prompts-list" style="margin-top:10px;"></div>
  </div>
</div>

<!-- BOTTOM NAV -->
<div class="bottom-nav">
  <button class="nav-btn active" data-tab="groups" onclick="switchTab('groups')"><span>🧩</span>الجروبات</button>
  <button class="nav-btn" data-tab="tasks" onclick="switchTab('tasks')"><span>✅</span>المهام</button>
  <button class="nav-btn" data-tab="accounts" onclick="switchTab('accounts')"><span>🤖</span>الحسابات</button>
  <button class="nav-btn" data-tab="settings" onclick="switchTab('settings')"><span>⚙️</span>البرومبتات</button>
</div>

<!-- MODAL: ADD AGENT (MUSE / INSTINCT) -->
<div id="modal-agent" class="modal-bg" onclick="if(event.target===this)closeModals()">
  <div class="modal">
    <div class="title">إضافة حساب Muse أو Instinct</div>
    <label>المنصة</label>
    <select id="ag-provider" onchange="document.getElementById('ag-email-wrap').style.display=this.value==='instinct'?'block':'none'">
      <option value="muse">Meta Muse (Zero-Token Hook كل 20 ثانية)</option>
      <option value="instinct">Instinct (Email Push عبر Gmail)</option>
    </select>
    <label>اسم تعريفي للحساب</label>
    <input id="ag-label" placeholder="مثلاً: Muse Coder 1 أو Instinct Reviewer" />
    <div id="ag-email-wrap" style="display:none;">
      <label>إيميل Gmail المرتبط بحساب Instinct (للإيقاظ الفوري)</label>
      <input id="ag-email" placeholder="example@gmail.com" />
    </div>
    <label>التخصص الافتراضي</label>
    <select id="ag-role"></select>
    <button class="btn btn-primary" style="margin-top:14px;" onclick="createAgent()">إنشاء الحساب وتوليد برومبت الربط</button>
  </div>
</div>

<!-- MODAL: ADD GEMINI KEY -->
<div id="modal-gemini" class="modal-bg" onclick="if(event.target===this)closeModals()">
  <div class="modal">
    <div class="title">إضافة مفتاح Gemini API</div>
    <label>اسم المفتاح</label>
    <input id="gm-label" placeholder="مثلاً: Gemini Account 1 (Voice + Advisor)" />
    <label>مفتاح API من Google AI Studio</label>
    <input id="gm-key" type="password" placeholder="AIza..." />
    <label>اختر الوظائف التي يعمل عليها هذا المفتاح:</label>
    <div class="chips" id="gm-caps">
      <span class="chip on" data-cap="voice" onclick="this.classList.toggle('on')">🎤 تفريغ الفويس</span>
      <span class="chip on" data-cap="advisor" onclick="this.classList.toggle('on')">🧠 إشراف ومراجعة</span>
      <span class="chip on" data-cap="vision" onclick="this.classList.toggle('on')">🖼️ تحليل صور/فيديو</span>
      <span class="chip" data-cap="image_gen" onclick="this.classList.toggle('on')">🎨 صور (Nano Banana)</span>
      <span class="chip" data-cap="video_gen" onclick="this.classList.toggle('on')">🎬 توليد فيديو</span>
      <span class="chip" data-cap="leader" onclick="this.classList.toggle('on')">👑 قائد جروب</span>
    </div>
    <button class="btn btn-primary" style="margin-top:14px;" onclick="createGemini()">حفظ مفتاح Gemini</button>
  </div>
</div>

<!-- MODAL: CREATE GROUP -->
<div id="modal-group" class="modal-bg" onclick="if(event.target===this)closeModals()">
  <div class="modal">
    <div class="title">إنشاء جروب جديد (Squad)</div>
    <label>اسم الجروب</label>
    <input id="gr-name" placeholder="مثلاً: جروب البرمجة أو جروب الترجمة" />
    <label>التصنيف</label>
    <select id="gr-cat">
      <option value="coding">💻 برمجة وأكواد</option>
      <option value="translation">🌐 ترجمة وتدقيق</option>
      <option value="images">🎨 صور وتصميم</option>
      <option value="video">🎬 فيديو وسيناريو</option>
      <option value="research">🔍 بحث وتلخيص</option>
    </select>
    <label>قائد الجروب (Leader)</label>
    <select id="gr-leader"></select>
    <label>المشرف المستقل (Advisor - اختياري)</label>
    <select id="gr-advisor"></select>
    <label>اختر المساعدين (Workers) داخل الجروب:</label>
    <div id="gr-workers-box" class="chips"></div>
    <button class="btn btn-primary" style="margin-top:14px;" onclick="createGroup()">حفظ الجروب</button>
  </div>
</div>

<!-- MODAL: SETUP PROMPT VIEWER -->
<div id="modal-setup" class="modal-bg" onclick="if(event.target===this)closeModals()">
  <div class="modal">
    <div class="title" id="setup-title">إعدادات الربط</div>
    <textarea id="setup-text" rows="12" readonly style="direction:rtl;font-size:12px;"></textarea>
    <button class="btn btn-primary" style="margin-top:10px;" onclick="copyText(document.getElementById('setup-text').value)">📋 نسخ البرومبت بالكامل</button>
  </div>
</div>

<script>
if ('serviceWorker' in navigator) navigator.serviceWorker.register('/sw.js').catch(()=>{});

const state = { groups: [], agents: [], gemini: [], prompts: [], activeGroup: null, selectedTargets: ['LEADER'], pendingMedia: [], mediaRecorder: null, audioChunks: [] };

function pinHeaders() {
  const p = localStorage.getItem('muse_hub_pin') || '';
  return p ? { 'X-Admin-Pin': p } : {};
}
async function api(path, opts = {}) {
  const res = await fetch(path, { ...opts, headers: { 'Content-Type': 'application/json', ...pinHeaders(), ...(opts.headers || {}) } });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) { toast(data.error || 'حدث خطأ'); throw new Error(data.error || 'err'); }
  return data;
}
function toast(msg) {
  const t = document.getElementById('toast');
  t.textContent = msg; t.style.display = 'block';
  setTimeout(() => t.style.display = 'none', 2600);
}
function copyText(txt) {
  navigator.clipboard.writeText(txt).then(() => toast('تم النسخ بنجاح ✓'));
}
function closeModals() {
  document.querySelectorAll('.modal-bg').forEach(m => m.classList.remove('open'));
}
function switchTab(tab) {
  document.querySelectorAll('.view').forEach(v => v.classList.remove('active'));
  document.getElementById('view-' + tab).classList.add('active');
  document.querySelectorAll('.nav-btn').forEach(b => b.classList.toggle('active', b.dataset.tab === tab));
  if (tab === 'groups') loadAll();
  if (tab === 'tasks') loadTasks();
  if (tab === 'accounts') loadAll();
  if (tab === 'settings') renderPrompts();
}
function savePin() {
  localStorage.setItem('muse_hub_pin', document.getElementById('admin-pin-input').value.trim());
  toast('تم حفظ رمز الحماية ✓');
  loadAll();
}

async function loadAll() {
  document.getElementById('base-url-text').textContent = location.origin;
  document.getElementById('admin-pin-input').value = localStorage.getItem('muse_hub_pin') || '';
  try {
    const [g, a, gm, pr] = await Promise.all([
      api('/api/groups'), api('/api/accounts/agents'), api('/api/accounts/gemini'), api('/api/prompts')
    ]);
    state.groups = g.groups || []; state.agents = a.accounts || []; state.gemini = gm.keys || []; state.prompts = pr.prompts || [];
    renderGroups(); renderAccounts(); renderPrompts();
  } catch (e) {}
}

function renderGroups() {
  const el = document.getElementById('groups-list');
  if (!state.groups.length) {
    el.innerHTML = '<div class="card" style="text-align:center;padding:28px;"><div class="title">مفيش جروبات لسه</div><div class="sub">أضف حسابات Muse/Gemini من تبويب الحسابات ثم اضغط + جروب جديد</div></div>';
    return;
  }
  el.innerHTML = state.groups.map(g => \`
    <div class="card" onclick="openGroup('\${g.id}')">
      <div class="card-row">
        <div class="title">\${escapeHtml(g.name)}</div>
        <span class="pill pill-purple">\${escapeHtml(g.category)}</span>
      </div>
      <div class="sub">القائد: \${escapeHtml(g.leader_id)} · الأعضاء: \${(g.members||[]).length}</div>
    </div>
  \`).join('');
}

function renderAccounts() {
  const agEl = document.getElementById('agents-list');
  agEl.innerHTML = state.agents.length ? state.agents.map(a => \`
    <div class="card" style="margin-bottom:8px;background:#111115;">
      <div class="card-row">
        <div>
          <div class="title">\${a.provider === 'muse' ? '🟣' : '🟢'} \${escapeHtml(a.label)}</div>
          <div class="sub">\${a.provider.toUpperCase()} · \${escapeHtml(a.role_template)} · Ping v\${a.ping_version}</div>
        </div>
        <button class="btn btn-sec btn-sm" onclick="showAgentSetup('\${a.id}')">📋 برومبت الربط</button>
      </div>
    </div>
  \`).join('') : '<div class="sub">لا توجد حسابات Muse أو Instinct بعد.</div>';

  const gmEl = document.getElementById('gemini-list');
  gmEl.innerHTML = state.gemini.length ? state.gemini.map(k => \`
    <div class="card" style="margin-bottom:8px;background:#111115;">
      <div class="card-row">
        <div>
          <div class="title">✨ \${escapeHtml(k.label)}</div>
          <div class="sub">الوظائف: \${(JSON.parse(k.capabilities_json||'[]')).join(' · ')}</div>
        </div>
        <span class="pill \${k.status==='active'?'pill-green':'pill-amber'}">\${k.status}</span>
      </div>
    </div>
  \`).join('') : '<div class="sub">لا توجد مفاتيح Gemini API بعد.</div>';
}

function renderPrompts() {
  const el = document.getElementById('prompts-list');
  el.innerHTML = state.prompts.map(p => \`
    <div class="card" style="background:#111115;">
      <div class="card-row">
        <div class="title" style="font-size:13px;">\${escapeHtml(p.title)}</div>
        <button class="btn btn-sec btn-sm" onclick="copyText(\${JSON.stringify(p.prompt)})">نسخ</button>
      </div>
      <div class="sub" style="margin-top:6px;">\${escapeHtml(p.prompt)}</div>
    </div>
  \`).join('');
}

function openAgentModal() {
  document.getElementById('ag-role').innerHTML = state.prompts.map(p => \`<option value="\${p.id}">\${p.title}</option>\`).join('');
  document.getElementById('modal-agent').classList.add('open');
}
async function createAgent() {
  const provider = document.getElementById('ag-provider').value;
  const label = document.getElementById('ag-label').value.trim();
  const wake_email = document.getElementById('ag-email').value.trim();
  const role_template = document.getElementById('ag-role').value;
  if (!label) return toast('اكتب اسم الحساب');
  const data = await api('/api/accounts/agents', { method: 'POST', body: JSON.stringify({ provider, label, wake_email, role_template }) });
  closeModals();
  await loadAll();
  document.getElementById('setup-title').textContent = 'برومبت الربط والمفتاح (انسخه الآن)';
  document.getElementById('setup-text').value = data.setup_prompt;
  document.getElementById('modal-setup').classList.add('open');
}
function showAgentSetup(id) {
  const a = state.agents.find(x => x.id === id);
  if (!a) return;
  const pr = (state.prompts.find(p => p.id === a.role_template) || {}).prompt || '';
  const url = location.origin;
  const txt = a.provider === 'muse'
    ? \`1) أنشئ Custom Connector على \${url}/api (Authorization: Bearer <YOUR_KEY>) واضبط الصلاحيات على Allow.\n\n2) أنشئ Hook يراقب \${url}/ping/\${a.id} كل 20 ثانية (بصفر توكنز) وعند تغير version اسحب المهمة من \${url}/api/accounts/\${a.id}/next-task ونفذها وارفعها إلى \${url}/api/tasks/{task_id}/complete.\n\n3) تعليمات الدور الثابتة:\n\${pr}\`
    : \`اربطني بسيرفر \${url} عبر REST API (Authorization: Bearer في الـ Vault).\nالسحب: GET \${url}/api/accounts/\${a.id}/next-task\nالرفع: POST \${url}/api/tasks/{task_id}/complete\nعند وصول إيميل بعنوان [TASK-WAKE] على Gmail المرتبط بك استيقظ فوراً ونفّذ المهمة.\n\nتعليمات الدور:\n\${pr}\`;
  document.getElementById('setup-title').textContent = 'تعليمات ربط ' + a.label;
  document.getElementById('setup-text').value = txt;
  document.getElementById('modal-setup').classList.add('open');
}

function openGeminiModal() { document.getElementById('modal-gemini').classList.add('open'); }
async function createGemini() {
  const label = document.getElementById('gm-label').value.trim();
  const api_key = document.getElementById('gm-key').value.trim();
  const capabilities = [...document.querySelectorAll('#gm-caps .chip.on')].map(c => c.dataset.cap);
  if (!label || !api_key) return toast('أكمل الاسم والمفتاح');
  await api('/api/accounts/gemini', { method: 'POST', body: JSON.stringify({ label, api_key, capabilities }) });
  closeModals(); toast('تم حفظ مفتاح Gemini ✓'); loadAll();
}

function openGroupModal() {
  const opts = [
    ...state.agents.map(a => \`<option value="\${a.provider}:\${a.id}">\${a.label} (\${a.provider})</option>\`),
    ...state.gemini.map(g => \`<option value="gemini:\${g.id}">\${g.label} (Gemini API)</option>\`)
  ].join('');
  document.getElementById('gr-leader').innerHTML = opts || '<option value="">أضف حساباً أولاً</option>';
  document.getElementById('gr-advisor').innerHTML = '<option value="">بدون مشرف</option>' + opts;
  document.getElementById('gr-workers-box').innerHTML = [
    ...state.agents.map(a => \`<span class="chip" data-val="\${a.provider}:\${a.id}" onclick="this.classList.toggle('on')">\${escapeHtml(a.label)}</span>\`),
    ...state.gemini.map(g => \`<span class="chip" data-val="gemini:\${g.id}" onclick="this.classList.toggle('on')">✨ \${escapeHtml(g.label)}</span>\`)
  ].join('') || '<div class="sub">أضف حسابات أولاً من تبويب الحسابات</div>';
  document.getElementById('modal-group').classList.add('open');
}
async function createGroup() {
  const name = document.getElementById('gr-name').value.trim();
  const category = document.getElementById('gr-cat').value;
  const leaderVal = document.getElementById('gr-leader').value;
  const advVal = document.getElementById('gr-advisor').value;
  if (!name || !leaderVal) return toast('أدخل الاسم واختر القائد');
  const [leader_type, leader_id] = leaderVal.split(':');
  const [advisor_type, advisor_id] = advVal ? advVal.split(':') : ['', ''];
  const members = [...document.querySelectorAll('#gr-workers-box .chip.on')].map(c => {
    const [member_type, member_id] = c.dataset.val.split(':');
    return { member_type, member_id, role_label: c.textContent };
  });
  await api('/api/groups', { method: 'POST', body: JSON.stringify({ name, category, leader_type, leader_id, advisor_type, advisor_id, members }) });
  closeModals(); toast('تم إنشاء الجروب ✓'); loadAll();
}

async function openGroup(groupId) {
  state.activeGroup = state.groups.find(g => g.id === groupId);
  state.selectedTargets = ['LEADER'];
  state.pendingMedia = [];
  document.getElementById('chat-title').textContent = state.activeGroup.name;
  document.getElementById('chat-sub').textContent = \`1 Leader · \${(state.activeGroup.members||[]).length} Workers\`;
  renderTargetChips();
  document.querySelectorAll('.view').forEach(v => v.classList.remove('active'));
  document.getElementById('view-chat').classList.add('active');
  await loadGroupFeed();
}

function renderTargetChips() {
  const g = state.activeGroup;
  const chips = [
    { id: 'LEADER', label: '👑 القائد (Leader)' },
    ...(g.members || []).map(m => ({ id: \`\${m.member_type}:\${m.member_id}\`, label: m.role_label })),
    ...(g.advisor_id ? [{ id: \`\${g.advisor_type}:\${g.advisor_id}\`, label: '🧠 المشرف (Advisor)' }] : [])
  ];
  document.getElementById('target-chips').innerHTML = chips.map(c =>
    \`<span class="chip \${state.selectedTargets.includes(c.id)?'on':''}" onclick="toggleTarget('\${c.id}')">\${escapeHtml(c.label)}</span>\`
  ).join('');
}
function toggleTarget(id) {
  if (id === 'LEADER') { state.selectedTargets = ['LEADER']; }
  else {
    state.selectedTargets = state.selectedTargets.filter(x => x !== 'LEADER');
    if (state.selectedTargets.includes(id)) state.selectedTargets = state.selectedTargets.filter(x => x !== id);
    else state.selectedTargets.push(id);
    if (!state.selectedTargets.length) state.selectedTargets = ['LEADER'];
  }
  renderTargetChips();
}

async function loadGroupFeed() {
  if (!state.activeGroup) return;
  const data = await api(\`/api/groups/\${state.activeGroup.id}/feed\`);
  const tasksEl = document.getElementById('chat-tasks');
  const activeTasks = (data.tasks || []).slice(0, 4);
  tasksEl.innerHTML = activeTasks.map(t => \`
    <div class="card" style="padding:10px 12px;margin-bottom:8px;">
      <div class="card-row">
        <span style="font-size:12px;font-weight:700;">\${escapeHtml(t.assigned_to)}</span>
        <span class="pill \${t.status==='done'?'pill-green':t.status==='in_progress'?'pill-amber':'pill-gray'}">\${t.status}</span>
      </div>
      <div class="sub">\${escapeHtml(t.title)}</div>
    </div>
  \`).join('');

  const msgEl = document.getElementById('chat-messages');
  msgEl.innerHTML = (data.messages || []).map(m => {
    const media = JSON.parse(m.media_urls_json || '[]').map(u =>
      /\.(png|jpg|jpeg|webp|gif)$/i.test(u)
        ? \`<img class="media-thumb" src="\${u}" />\`
        : \`<div style="margin-top:6px;"><a href="\${u}" target="_blank" style="color:#c4b5fd;">📎 تحميل الملف المرفق</a></div>\`
    ).join('');
    return \`<div class="bubble \${m.sender_type==='user'?'bubble-user':'bubble-agent'}">
      <div style="font-size:11px;opacity:.75;margin-bottom:4px;font-weight:700;">\${escapeHtml(m.sender_label)}</div>
      <div>\${formatMd(m.content_md)}</div>\${media}
    </div>\`;
  }).join('');
}

async function handleFileUpload(e) {
  const file = e.target.files[0]; if (!file) return;
  toast('جاري رفع الملف على R2...');
  const fd = new FormData(); fd.append('file', file);
  const res = await fetch('/api/media/upload', { method: 'POST', headers: pinHeaders(), body: fd });
  const data = await res.json();
  if (!res.ok) return toast(data.error || 'فشل الرفع');
  state.pendingMedia.push(data.url);
  const p = document.getElementById('attach-preview');
  p.style.display = 'block'; p.textContent = \`📎 مرفقات جاهزة (\${state.pendingMedia.length}): \${file.name}\`;
  toast('تم رفع الملف ✓');
}

async function toggleVoice() {
  const btn = document.getElementById('mic-btn');
  if (state.mediaRecorder && state.mediaRecorder.state === 'recording') {
    state.mediaRecorder.stop(); btn.classList.remove('rec'); return;
  }
  try {
    const stream = await navigator.mediaDevices.getUserMedia({ audio: true });
    state.audioChunks = [];
    state.mediaRecorder = new MediaRecorder(stream);
    state.mediaRecorder.ondataavailable = e => state.audioChunks.push(e.data);
    state.mediaRecorder.onstop = async () => {
      stream.getTracks().forEach(t => t.stop());
      toast('جاري تفريغ الفويس عبر Gemini...');
      const blob = new Blob(state.audioChunks, { type: 'audio/webm' });
      const fd = new FormData(); fd.append('audio', blob, 'voice.webm');
      const res = await fetch('/api/voice/transcribe', { method: 'POST', headers: pinHeaders(), body: fd });
      const data = await res.json();
      if (res.ok && data.text) {
        document.getElementById('msg-input').value = data.text;
        toast('تم تفريغ الفويس ✓ راجعه واضغط إرسال');
      } else { toast(data.error || 'أضف مفتاح Gemini مفعّل به تفريغ الفويس'); }
    };
    state.mediaRecorder.start(); btn.classList.add('rec'); toast('جاري التسجيل... اضغط المايك للإيقاف');
  } catch (err) { toast('اسمح بصلاحية الميكروفون من المتصفح'); }
}

async function sendMessage() {
  const input = document.getElementById('msg-input');
  const text = input.value.trim();
  if (!text && !state.pendingMedia.length) return;
  input.value = '';
  await api(\`/api/groups/\${state.activeGroup.id}/messages\`, {
    method: 'POST',
    body: JSON.stringify({ text, targets: state.selectedTargets, media_urls: state.pendingMedia })
  });
  state.pendingMedia = [];
  document.getElementById('attach-preview').style.display = 'none';
  toast('تم الإرسال وإيقاظ الوكلاء ✓');
  await loadGroupFeed();
}

async function loadTasks() {
  const data = await api('/api/tasks');
  document.getElementById('tasks-list').innerHTML = (data.tasks || []).map(t => \`
    <div class="card">
      <div class="card-row">
        <div class="title">\${escapeHtml(t.title)}</div>
        <span class="pill \${t.status==='done'?'pill-green':t.status==='in_progress'?'pill-amber':'pill-gray'}">\${t.status}</span>
      </div>
      <div class="sub">المكلّف: \${escapeHtml(t.assigned_to)} (\${t.assigned_type})</div>
    </div>
  \`).join('') || '<div class="sub">لا توجد مهام بعد.</div>';
}

function escapeHtml(s='') { return String(s).replace(/[&<>"']/g, m => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[m])); }
function formatMd(md='') {
  const parts = String(md).split(/\`\`\`([\s\S]*?)\`\`\`/g);
  return parts.map((part, i) => {
    if (i % 2 === 1) {
      const clean = part.replace(/^[a-zA-Z0-9_-]+\n/, '');
      return \`<div class="code-box"><button class="copy-mini" onclick="copyText(\${JSON.stringify(clean)})">Copy</button><pre style="margin:0">\${escapeHtml(clean)}</pre></div>\`;
    }
    return escapeHtml(part).replace(/\*\*(.*?)\*\*/g, '<b>$1</b>');
  }).join('');
}

loadAll();
</script>
</body>
</html>`;
