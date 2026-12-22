import { APP_HTML, MANIFEST_JSON, SW_JS, ICON_SVG, ICON_512_PNG_B64, ICON_192_PNG_B64 } from "./ui.js";
import { ROLE_PROMPTS, PROMPT_LIBRARY, SAFE_SCOPE_TEXT, SAFE_SCOPE_INSTRUCTION, AGENT_USER_AGENT, AGENT_USER_AGENT_INSTRUCTION, WAITING_APPROVAL_TEXT, WAITING_APPROVAL_INSTRUCTION, scopeSamplesForRole } from "./prompts.js";

const json = (data, status = 200, extraHeaders = {}) =>
  new Response(JSON.stringify(data), {
    status,
    headers: { "Content-Type": "application/json; charset=utf-8", ...extraHeaders }
  });

const nowIso = () => new Date().toISOString();
const uid = (p) => `${p}_${crypto.randomUUID().slice(0, 10)}`;

// ===== ED25519 TASK SIGNING (Owner Device + Hub Delegation) =====
const TASK_SIG_VERSION = "ed25519-v1";
const TASK_SIG_TTL_MS = 60 * 60 * 1000;
const TASK_CANONICAL_FORMAT = "muse-hub-task-v1\ntask_id=<task_id>\naccount_id=<account_id>\ncreated_at=<created_at>\nexpires_at=<expires_at>\nsigner=<signer>\ntext=<signed_text>";

function sigBytesToBase64(bytes) {
  let bin = "";
  const arr = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  for (let i = 0; i < arr.length; i++) bin += String.fromCharCode(arr[i]);
  return btoa(bin);
}

function sigBase64ToBytes(b64) {
  const bin = atob(String(b64 || "").trim());
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

function spkiToPem(spkiBuf) {
  const b64 = sigBytesToBase64(new Uint8Array(spkiBuf));
  const lines = b64.match(/.{1,64}/g) || [b64];
  return `-----BEGIN PUBLIC KEY-----\n${lines.join("\n")}\n-----END PUBLIC KEY-----`;
}

function buildCanonicalTaskPayload({ task_id, account_id, created_at, expires_at, signer, text }) {
  return [
    "muse-hub-task-v1",
    `task_id=${String(task_id || "")}`,
    `account_id=${String(account_id || "")}`,
    `created_at=${String(created_at || "")}`,
    `expires_at=${String(expires_at || "")}`,
    `signer=${String(signer || "")}`,
    `text=${String(text || "")}`
  ].join("\n");
}

let _signingSchemaReady = false;
async function buildGroupContextForTask(env, groupId, accountId, groupRole, threadId = "") {
  if (!groupId) return null;
  try {
    const grp = await env.DB.prepare("SELECT id, name, category, leader_id, leader_type, advisor_id, advisor_type FROM groups WHERE id = ?").bind(groupId).first();
    if (!grp) return null;
    const { results: members } = await env.DB.prepare(
      "SELECT member_id, member_type, group_role, role_title FROM group_members WHERE group_id = ?"
    ).bind(groupId).all().catch(() => ({ results: [] }));
    const { results: accs } = await env.DB.prepare(
      "SELECT id, label, provider, role_template, last_ping_at, last_seen FROM agent_accounts"
    ).all().catch(() => ({ results: [] }));
    const accMap = new Map((accs || []).map(a => [a.id, a]));
    const nowMs = Date.now();
    const roster = [];
    const seen = new Set();
    const pushMember = (id, type, gRole, rTitle) => {
      if (!id || seen.has(id)) return;
      seen.add(id);
      const a = accMap.get(id);
      const lastTs = Date.parse(a?.last_ping_at || a?.last_seen || "");
      const online = Number.isFinite(lastTs) && (nowMs - lastTs) < 120000;
      roster.push({
        account_id: id,
        label: a ? a.label : id,
        type: type || (a ? a.provider : "muse"),
        group_role: gRole || "worker",
        role_title: rTitle || (a?.role_template || ""),
        is_you: id === accountId,
        online
      });
    };
    if (grp.leader_id) pushMember(grp.leader_id, grp.leader_type, "leader", "قائد الجروب");
    if (grp.advisor_id) pushMember(grp.advisor_id, grp.advisor_type, "advisor", "مستشار");
    for (const m of (members || [])) {
      pushMember(m.member_id, m.member_type, m.group_role || "worker", m.role_title || "");
    }
    const { results: recent } = await env.DB.prepare(
      "SELECT sender_label, sender_type, content_md, created_at FROM messages WHERE group_id = ? AND COALESCE(thread_id,'') = ? ORDER BY created_at DESC LIMIT 6"
    ).bind(groupId, threadId || "").all().catch(() => ({ results: [] }));
    return {
      group_id: grp.id,
      group_name: grp.name,
      category: grp.category || "",
      your_role: groupRole || "member",
      members_count: roster.length,
      other_members_count: Math.max(0, roster.length - (seen.has(accountId) ? 1 : 0)),
      roster,
      recent_messages: (recent || []).reverse().map(m => ({
        sender: m.sender_label || m.sender_type || "",
        text: String(m.content_md || "").slice(0, 260),
        at: m.created_at || ""
      }))
    };
  } catch {
    return null;
  }
}

async function ensureSigningSchema(env) {
  if (_signingSchemaReady) return;
  await env.DB.prepare(
    "CREATE TABLE IF NOT EXISTS signing_keys (role TEXT PRIMARY KEY, key_id TEXT NOT NULL, public_key_pem TEXT NOT NULL, private_key_pkcs8_b64 TEXT DEFAULT '', created_at TEXT NOT NULL)"
  ).run().catch(() => {});
  const cols = [
    "ALTER TABLE tasks ADD COLUMN sig_version TEXT DEFAULT ''",
    "ALTER TABLE tasks ADD COLUMN sig_signer TEXT DEFAULT ''",
    "ALTER TABLE tasks ADD COLUMN sig_key_id TEXT DEFAULT ''",
    "ALTER TABLE tasks ADD COLUMN sig_created_at TEXT DEFAULT ''",
    "ALTER TABLE tasks ADD COLUMN sig_expires_at TEXT DEFAULT ''",
    "ALTER TABLE tasks ADD COLUMN sig_b64 TEXT DEFAULT ''",
    "ALTER TABLE tasks ADD COLUMN attempt_id TEXT DEFAULT ''",
    "ALTER TABLE tasks ADD COLUMN lease_token TEXT DEFAULT ''"
  ];
  for (const sql of cols) {
    try { await env.DB.prepare(sql).run(); } catch (_) {}
  }
  _signingSchemaReady = true;
}

async function getOrCreateHubSigningKey(env) {
  await ensureSigningSchema(env);
  const existing = await env.DB.prepare("SELECT * FROM signing_keys WHERE role = 'hub_delegation'").first().catch(() => null);
  if (existing && existing.private_key_pkcs8_b64 && existing.public_key_pem) return existing;
  const kp = await crypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"]);
  const spki = await crypto.subtle.exportKey("spki", kp.publicKey);
  const pkcs8 = await crypto.subtle.exportKey("pkcs8", kp.privateKey);
  const public_key_pem = spkiToPem(spki);
  const private_key_pkcs8_b64 = sigBytesToBase64(new Uint8Array(pkcs8));
  const key_id = "hub_" + (await sha256(public_key_pem)).slice(0, 12);
  const created_at = nowIso();
  await env.DB.prepare(
    "INSERT OR REPLACE INTO signing_keys (role, key_id, public_key_pem, private_key_pkcs8_b64, created_at) VALUES ('hub_delegation', ?, ?, ?, ?)"
  ).bind(key_id, public_key_pem, private_key_pkcs8_b64, created_at).run();
  return { role: "hub_delegation", key_id, public_key_pem, private_key_pkcs8_b64, created_at };
}

async function getPublicSigningKeys(env) {
  const hub = await getOrCreateHubSigningKey(env);
  const owner = await env.DB.prepare("SELECT role, key_id, public_key_pem, created_at FROM signing_keys WHERE role = 'owner_device'").first().catch(() => null);
  return {
    algorithm: "Ed25519",
    version: TASK_SIG_VERSION,
    canonical_format: TASK_CANONICAL_FORMAT,
    owner_device: owner ? { key_id: owner.key_id, public_key_pem: owner.public_key_pem, created_at: owner.created_at } : null,
    hub_delegation: { key_id: hub.key_id, public_key_pem: hub.public_key_pem, created_at: hub.created_at }
  };
}

async function signTaskWithHub(env, { task_id, account_id, created_at, expires_at, text }) {
  const hub = await getOrCreateHubSigningKey(env);
  const created = created_at || nowIso();
  const expires = expires_at || new Date(Date.parse(created) + TASK_SIG_TTL_MS).toISOString();
  const canonical = buildCanonicalTaskPayload({
    task_id, account_id, created_at: created, expires_at: expires, signer: "hub_delegation", text
  });
  const privKey = await crypto.subtle.importKey(
    "pkcs8",
    sigBase64ToBytes(hub.private_key_pkcs8_b64),
    { name: "Ed25519" },
    false,
    ["sign"]
  );
  const sigBuf = await crypto.subtle.sign("Ed25519", privKey, new TextEncoder().encode(canonical));
  return {
    sig_version: TASK_SIG_VERSION,
    sig_signer: "hub_delegation",
    sig_key_id: hub.key_id,
    sig_created_at: created,
    sig_expires_at: expires,
    sig_b64: sigBytesToBase64(new Uint8Array(sigBuf))
  };
}

async function saveTaskSignature(env, taskId, sig) {
  await ensureSigningSchema(env);
  await env.DB.prepare(
    "UPDATE tasks SET sig_version = ?, sig_signer = ?, sig_key_id = ?, sig_created_at = ?, sig_expires_at = ?, sig_b64 = ? WHERE id = ?"
  ).bind(sig.sig_version, sig.sig_signer, sig.sig_key_id, sig.sig_created_at, sig.sig_expires_at, sig.sig_b64, taskId).run().catch(() => {});
}

async function sha256(str) {
  const buf = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(str));
  return [...new Uint8Array(buf)].map(b => b.toString(16).padStart(2, "0")).join("");
}

function checkAdmin(req, env) {
  if (!env.APP_ADMIN_PIN) return true;
  return req.headers.get("X-Admin-Pin") === env.APP_ADMIN_PIN;
}

async function authAgentByBearerOnly(req, env) {
  const auth = req.headers.get("Authorization") || "";
  const token = auth.startsWith("Bearer ") ? auth.slice(7).trim() : (req.headers.get("X-API-Key") || "").trim();
  if (!token) return null;
  const hash = await sha256(token);
  return await env.DB.prepare("SELECT * FROM agent_accounts WHERE api_key_hash = ? LIMIT 1").bind(hash).first().catch(() => null);
}

async function authAgent(req, env, accountId) {
  const auth = req.headers.get("Authorization") || "";
  const token = auth.startsWith("Bearer ") ? auth.slice(7).trim() : "";
  if (!token) return null;
  const hash = await sha256(token);
  const row = await env.DB.prepare("SELECT * FROM agent_accounts WHERE id = ? AND api_key_hash = ?")
    .bind(accountId, hash).first();
  return row || null;
}

async function wakeAgent(env, accountId, taskId, rawTitle) {
  const title = redactSecrets(rawTitle || "");
  const acc = await env.DB.prepare("SELECT * FROM agent_accounts WHERE id = ?").bind(accountId).first();
  if (!acc) return;
  // Always bump ping_version for Muse Zero-Token Hooks
  await env.DB.prepare("UPDATE agent_accounts SET ping_version = ping_version + 1 WHERE id = ?")
    .bind(accountId).run();

  // local_cli: the ping_version bump above is the wake signal — the
  // Local Listener on the laptop polls GET /ping/:id every 10s (zero tokens).
  // claude_cloud: POST the Routine trigger so it wakes even with laptop off.
  if (acc.provider === "claude_cloud" && acc.trigger_url && /^https:\/\//i.test(acc.trigger_url)) {
    await fetch(acc.trigger_url, {
      method: "POST",
      headers: { "Content-Type": "application/json", "User-Agent": AGENT_USER_AGENT },
      body: JSON.stringify({
        event: "task_wake",
        account_id: acc.id,
        task_id: taskId,
        title: String(title || "").slice(0, 120),
        next_task_path: `/api/accounts/${acc.id}/next-task`,
        complete_path: `/api/tasks/${taskId}/complete`
      })
    }).catch(() => {});
  }

  // If Instinct & configured with Resend + wake_email, send instant Push email
  if (acc.provider === "instinct" && acc.wake_email && env.RESEND_API_KEY) {
    await fetch("https://api.resend.com/emails", {
      method: "POST",
      headers: {
        "Authorization": `Bearer ${env.RESEND_API_KEY}`,
        "Content-Type": "application/json",
        "User-Agent": AGENT_USER_AGENT
      },
      body: JSON.stringify({
        from: env.RESEND_FROM_EMAIL || "MuseHub <onboarding@resend.dev>",
        to: [acc.wake_email],
        subject: `[TASK-WAKE] ${taskId} — ${title.slice(0, 60)}`,
        text: `New task ready for ${acc.id}. Fetch via GET /api/accounts/${acc.id}/next-task`
      })
    }).catch(() => {});
  }
}

// ---- Local laptop agents (Codex CLI / Antigravity / Claude Code) ----
// Generates local_listener.mjs: zero-dependency Node script the owner runs
// on the laptop. Polls GET /ping/:id every 10s, claims via next-task,
// runs the local tool, posts the result to /complete.
const LOCAL_TOOLS = {
  codex: { label: "Codex CLI", cmd: "codex", args: ["exec"] },
  antigravity: { label: "Antigravity IDE", cmd: "", args: [] },
  claude_code: { label: "Claude Code CLI", cmd: "claude", args: ["-p"] }
};

// ---- Account job/role (optional: an account can be added with no job and
// assigned/changed later; the ready-to-copy prompt comes from the existing
// prompt library, with [APP_URL] and [ACCOUNT_ID] replaced) ----
const ROLE_LIBRARY_ID = {
  coding_leader: "lib_2_1", core_dev: "lib_2_2", surgical_fixer: "lib_2_3",
  code_reviewer: "lib_2_4", ui_specialist: "lib_2_5", qa_docs: "lib_2_6",
  visual_director: "lib_3_1", nano_banana: "lib_3_2",
  video_planner: "lib_4_1", video_analyst: "lib_4_2",
  advisor: "lib_5_1", voice_transcriber: "lib_5_2",
  translator: "lib_5_3", proofreader: "lib_5_3", researcher: "lib_5_4",
  codex_cli_builder: "lib_6_1", antigravity_architect: "lib_6_2",
  claude_code_reviewer: "lib_6_3", document_translator: "lib_5_5",
  ollama_local: "lib_6_4", opencode_aider: "lib_6_5"
};
const NO_ROLE_NOTE = "نفّذ المهام اللي توصلك من البرنامج من سكات وارفع نتيجتها، طالما مش محتاجة موافقة حقيقية فعلًا.";
function normalizeRoleTemplate(v) {
  const r = String(v ?? "").trim();
  return r === "none" ? "" : r;
}
const LINK_MODES = ["execute_scope", "notify_only"];
const normalizeLinkMode = (v) => LINK_MODES.includes(String(v || "").trim()) ? String(v).trim() : "execute_scope";
const parseJsonArray = (v) => {
  if (Array.isArray(v)) return v;
  try { const out = JSON.parse(v || "[]"); return Array.isArray(out) ? out : []; } catch { return []; }
};
function accountScope(acc = {}) {
  const linkMode = normalizeLinkMode(acc.link_mode);
  const storedSamples = parseJsonArray(acc.scope_samples_json || acc.scope_samples);
  const storedById = new Map(storedSamples.filter(sample => sample && sample.id).map(sample => [sample.id, sample]));
  // Current definitions always win, so accounts created before real
  // permission samples existed pick up permission_types/real_action on
  // their next test without touching their saved approval state.
  const samples = scopeSamplesForRole(acc.role_template || "")
    .map(sample => ({ ...(storedById.get(sample.id) || {}), ...sample }));
  const approvedTypes = parseJsonArray(acc.approved_scope_json || acc.approved_scope_types)
    .map(String).filter(id => samples.some(sample => sample.id === id));
  let scopeStatus = String(acc.scope_status || "").trim();
  if (linkMode === "notify_only") scopeStatus = "notify_only";
  else if (!scopeStatus) scopeStatus = approvedTypes.length ? "approved" : "pending_samples";
  return {
    link_mode: linkMode,
    owner_name: String(acc.owner_name || "").trim(),
    scope_status: scopeStatus,
    scope_samples: samples,
    approved_scope_types: approvedTypes,
    scope_approved_at: acc.scope_approved_at || ""
  };
}
function scopePromptText(acc = {}) {
  const scope = accountScope(acc);
  const owner = scope.owner_name
    ? `الحساب مربوط لصاحبه «${scope.owner_name}»`
    : "الحساب مربوط لصاحبه";
  if (scope.link_mode === "notify_only") {
    return `**وضع الحساب:** ${owner} — وضع «تنبيه فقط». بعد إنشاء الموصل وإدخال التوكن الآمن، راقب ping كل 5 ثوانٍ ونبّه بوجود مهام جديدة فقط بدون سحب أو تنفيذ.`;
  }
  return `**وضع الحساب:** ${owner} — وضع «تنفيذ بالمسار الآمن». مهام الرد النصي/الكودي بدون أثر خارجي (text_only_reply) تُنفّذ تلقائيًا وتُرفع على /complete، وأي فعل ذي أثر خارجي أو كارت سماح منصة يتوقف ويبلّغ /waiting-approval للموافقة.`;
}
function publicAccountScope(acc = {}) {
  const scope = accountScope(acc);
  const sampleTest = acc._scope_test || null;
  const bySample = new Map((sampleTest?.samples || []).map(item => [item.sample_id, item]));
  return {
    link_mode: scope.link_mode,
    owner_name: scope.owner_name,
    scope_status: scope.scope_status,
    scope_samples: scope.scope_samples.map(sample => {
      const test = bySample.get(sample.id);
      return test ? { ...sample, test_status: test.status, test_result: test.result_md, test_task_id: test.task_id, test_updated_at: test.updated_at } : { ...sample, test_status: "not_sent", test_result: "" };
    }),
    approved_scope_types: scope.approved_scope_types,
    scope_approved_at: scope.scope_approved_at,
    scope_test: sampleTest ? {
      batch_id: sampleTest.batch_id, total: sampleTest.total, done: sampleTest.done,
      failed: sampleTest.failed, pending: sampleTest.pending, in_progress: sampleTest.in_progress,
      waiting_approval: sampleTest.waiting_approval, sent_at: sampleTest.sent_at
    } : { batch_id: "", total: 0, done: 0, failed: 0, pending: 0, in_progress: 0, waiting_approval: 0, sent_at: "" }
  };
}
function buildRolePrompt(origin, accountOrId, roleTemplate) {
  const acc = accountOrId && typeof accountOrId === "object" ? accountOrId : { id: accountOrId, role_template: roleTemplate };
  const accountId = acc.id;
  const rt = normalizeRoleTemplate(roleTemplate ?? acc.role_template);
  if (!rt) return { role_template: "", role_title: "", role_prompt: "", ...publicAccountScope({ ...acc, role_template: "" }) };
  const role = ROLE_PROMPTS.find(p => p.id === rt);
  const lib = role ? PROMPT_LIBRARY.find(p => p.id === ROLE_LIBRARY_ID[role.id]) : null;
  let prompt = lib ? lib.prompt
    : `هذه تعليمات ثابتة من صاحب الحساب: دورك هو **${role ? role.title : rt}** على سيرفر \`[APP_URL]\` بحساب \`[ACCOUNT_ID]\`.\n${role ? role.prompt : "نفّذ المهام اللي تناسب وظيفتك دي من سكات، وارفع النتيجة عبر POST /api/tasks/{task_id}/complete."}`;
  prompt = prompt.split("[APP_URL]").join(origin).split("[ACCOUNT_ID]").join(accountId);
  const tail = [];
  if (!prompt.includes(origin)) tail.push(`رابط السيرفر: ${origin}`);
  if (!prompt.includes(accountId)) tail.push(`رقم حسابك على السيرفر: ${accountId}`);
  if (tail.length) prompt += `\n\n${tail.join("\n")}`;
  prompt = prompt.split("\n\n**طريقة ربط Muse Squad Hub")[0];
  prompt += SAFE_SCOPE_INSTRUCTION;
  prompt += `\n\n${scopePromptText({ ...acc, role_template: rt })}`;
  return { role_template: rt, role_title: role ? role.title : rt, role_prompt: prompt, ...publicAccountScope({ ...acc, role_template: rt }) };
}

function buildLocalListener({ origin, accountId, apiKey, tool, label, rolePrompt, linkMode = "execute_scope", scopeText = "" }) {
  const t = LOCAL_TOOLS[tool] || LOCAL_TOOLS.codex;
  const cfg = [
    `const APP_URL = ${JSON.stringify(origin)};`,
    `const ACCOUNT_ID = ${JSON.stringify(accountId)};`,
    `const API_KEY = ${JSON.stringify(apiKey)}; // مفتاح الربط — ما تشاركهوش`,
    `const TOOL = ${JSON.stringify(tool || "codex")}; // codex | antigravity | claude_code`,
    `const TOOL_CMD = ${JSON.stringify(t.cmd)}; // عدّله لو الأداة مش في PATH (مثلاً مسار كامل)`,
    `const ROLE_PROMPT = ${JSON.stringify(rolePrompt || "")};`,
    `const LINK_MODE = ${JSON.stringify(normalizeLinkMode(linkMode))}; // execute_scope | notify_only`,
    `const SAFE_SCOPE = ${JSON.stringify(SAFE_SCOPE_TEXT)};`,
    `const ACCOUNT_SCOPE = ${JSON.stringify(scopeText || "")};`,
    `const USER_AGENT = ${JSON.stringify(AGENT_USER_AGENT)}; // إلزامي: Cloudflare BIC على workers.dev بيحظر User-Agent افتراضية زي Python-urllib بـ403/1010`
  ].join("\n");
  const body = [
    "// Muse Squad Hub — Local Listener (بدون أي مكتبات خارجية، Node 18+)",
    "// التشغيل: حط الملف في فولدر المشروع على اللابتوب وشغّل:  node local_listener.mjs",
    "// بيراقب السيرفر كل 10 ثوانٍ (صفر توكنز وقت الانتظار). وضع التنفيذ ينفذ بالأداة المحلية من سكات، ووضع تنبيه فقط ينبّه في الطرفية من غير سحب أو تنفيذ.",
    "// بيشتغل واللابتوب مفتوح بس. للإيقاف: Ctrl+C",
    "import { spawnSync } from 'node:child_process';",
    "import { writeFileSync } from 'node:fs';",
    "",
    cfg,
    "",
    "const sleep = (ms) => new Promise((r) => setTimeout(r, ms));",
    "const authHeaders = { 'Authorization': 'Bearer ' + API_KEY, 'Content-Type': 'application/json', 'User-Agent': USER_AGENT };",
    "",
    "async function api(path, opts) {",
    "  const res = await fetch(APP_URL + path, { ...(opts || {}), headers: { ...authHeaders, ...((opts && opts.headers) || {}) } });",
    "  const data = await res.json().catch(() => ({}));",
    "  if (!res.ok) throw new Error(path + ' -> HTTP ' + res.status + ' ' + (data.error || ''));",
    "  return data;",
    "}",
    "",
    "function runTool(prompt, task) {",
    "  if (TOOL === 'antigravity') {",
    "    const file = 'muse-task-' + task.task_id + '.md';",
    "    writeFileSync(file, prompt, 'utf8');",
    "    return 'اتجهزت المهمة في ملف ' + file + ' داخل فولدر المشروع. افتحه في Antigravity ونفّذ المطلوب، وبعدين ابعت النتيجة من البرنامج أو عدّل الـ Listener لو عايز أتمتة كاملة.';",
    "  }",
    "  const args = TOOL === 'claude_code' ? ['-p', prompt] : ['exec', prompt];",
    "  const r = spawnSync(TOOL_CMD, args, { encoding: 'utf8', maxBuffer: 10 * 1024 * 1024, timeout: 14 * 60 * 1000 });",
    "  const out = ((r.stdout || '') + (r.stderr ? '\\n[stderr]\\n' + r.stderr : '')).trim();",
    "  if (r.error) return 'فشل تشغيل الأداة المحلية (' + TOOL_CMD + '): ' + r.error.message + '\\nاتأكد إن الأداة متثبتة وفي PATH أو عدّل TOOL_CMD في أول السكريبت.';",
    "  return out || ('الأداة خلصت من غير مخرجات (exit ' + r.status + ')');",
    "}",
    "",
    "async function workOnce() {",
    "  if (LINK_MODE === 'notify_only') return;",
    "  for (;;) {",
    "    const data = await api('/api/accounts/' + ACCOUNT_ID + '/next-task');",
    "    const task = data.task;",
    "    if (!task) return;",
    "    console.log('[' + new Date().toLocaleTimeString() + '] مهمة: ' + task.title);",
    "    const media = (task.media_urls && task.media_urls.length) ? '\\n\\nمرفقات (روابط تحميل):\\n' + task.media_urls.join('\\n') : '';",
    "    const scopeBlock = [SAFE_SCOPE, ACCOUNT_SCOPE, task.scope ? 'بيانات نطاق المهمة من الهب: ' + JSON.stringify(task.scope) : ''].filter(Boolean).join('\\n\\n');",
    "    const prompt = scopeBlock + '\\n\\n---\\n\\n' + (ROLE_PROMPT ? ROLE_PROMPT + '\\n\\n---\\n\\n' : '') + task.instructions + media;",
    "    let result;",
    "    try { result = runTool(prompt, task); }",
    "    catch (e) { result = 'خطأ أثناء التنفيذ المحلي: ' + String(e && e.message || e); }",
    "    await api('/api/tasks/' + task.task_id + '/complete', { method: 'POST', body: JSON.stringify({ result_md: result }) });",
    "    console.log('اترفعت نتيجة المهمة ' + task.task_id);",
    "  }",
    "}",
    "",
    "let lastVersion = null;",
    "console.log('Local Listener شغال للحساب ' + ACCOUNT_ID + ' (' + TOOL + ') — مراقبة كل 10 ثوانٍ، Ctrl+C للإيقاف');",
    "for (;;) {",
    "  try {",
    "    const res = await fetch(APP_URL + '/ping/' + ACCOUNT_ID, { headers: { 'User-Agent': USER_AGENT } });",
    "    const ping = await res.json().catch(() => ({}));",
    "    const changed = ping.version !== lastVersion;",
    "    if (changed || Number(ping.pending || 0) > 0) {",
    "      lastVersion = ping.version;",
    "      if (LINK_MODE === 'notify_only' || ping.link_mode === 'notify_only') { if (changed && Number(ping.pending || 0) > 0) console.log('🔔 تنبيه فقط: فيه ' + ping.pending + ' مهمة جديدة في Muse Squad Hub — ما اتسحبش محتواها وما اتنفذتش.'); }",
    "      else await workOnce();",
    "    }",
    "  } catch (e) { console.error('خطأ اتصال، هعيد المحاولة:', String(e && e.message || e)); }",
    "  await sleep(10000);",
    "}",
    ""
  ].join("\n");
  return body;
}

const normPriority = (v) => [1,2,3].includes(Number(v)) ? Number(v) : 2;
const normMaxLoops = (v, fallback = 2) => {
  const n = Number(v);
  return Number.isInteger(n) && n >= 1 && n <= 5 ? n : fallback;
};

// Auto-Secret Redactor: hides credential-looking strings before task text
// leaves the server (agent input_text, Gemini / OpenAI-compatible calls).
// The user's own chat message is stored as-is; only the outbound copy is
// redacted. Opt out per message with redact_secrets:false.
function redactSecrets(text) {
  if (text === null || text === undefined) return text;
  let out = String(text);
  const R = "[REDACTED_SECRET]";
  out = out.replace(/\bBearer\s+[A-Za-z0-9._~+\/=\-]{8,}/gi, `Bearer ${R}`);
  out = out.replace(/\bAIza[0-9A-Za-z_\-]{10,}/g, R);                       // Google API key
  out = out.replace(/\bgithub_pat_[A-Za-z0-9_]{20,}/g, R);                   // GitHub fine-grained PAT
  out = out.replace(/\bgh[pousr]_[A-Za-z0-9]{20,}/g, R);                     // GitHub classic tokens
  out = out.replace(/\bsk-(?:proj-|ant-|live-|test-)?[A-Za-z0-9_\-]{16,}/g, R); // OpenAI / Anthropic style
  out = out.replace(/\bmsh_[A-Za-z0-9]{16,}/g, R);                           // Muse Squad Hub agent key
  out = out.replace(/\bxox[baprs]-[A-Za-z0-9\-]{10,}/g, R);                 // Slack
  out = out.replace(/\bAKIA[0-9A-Z]{16}\b/g, R);                            // AWS access key id
  out = out.replace(/\bglpat-[A-Za-z0-9_\-]{16,}/g, R);                     // GitLab PAT
  out = out.replace(/\bhf_[A-Za-z0-9]{20,}/g, R);                            // Hugging Face
  out = out.replace(/\beyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{6,}/g, R); // JWT
  out = out.replace(/((?:api[_-]?key|secret|token|password|passwd)\s*[:=]\s*)['"]?[^\s'"]{8,}/gi, `$1${R}`);
  return out;
}
const maybeRedact = (text, redact = true) => redact === false ? String(text ?? "") : redactSecrets(text ?? "");

// Telemetry: SQL fragment computing duration_ms from claimed_at (or
// created_at when the task was never claimed) up to the bound "now" param.
// Usage: `UPDATE tasks SET ..., duration_ms = ${DURATION_SQL}, updated_at = ?`
// with the same now value bound twice, in order.
const DURATION_SQL = "MAX(0, CAST((julianday(?) - julianday(COALESCE(NULLIF(claimed_at, ''), created_at))) * 86400000 AS INTEGER))";

// Scheduled tasks: next run from a simple cron_label. Supports
// hourly/daily/weekly, "every N minutes|hours|days", "كل N دقيقة|ساعة|يوم"
// (and singular forms), and compact 30m / 6h / 2d. Returns null when the
// label is not understood (caller disables the schedule after running it).
function nextRunAfter(cronLabel, from = new Date()) {
  const label = String(cronLabel || "").trim().toLowerCase();
  if (!label) return null;
  const add = (ms) => new Date(from.getTime() + ms).toISOString();
  const MIN = 60 * 1000, HOUR = 60 * MIN, DAY = 24 * HOUR;
  if (["hourly", "every hour", "كل ساعة"].includes(label)) return add(HOUR);
  if (["daily", "every day", "كل يوم"].includes(label)) return add(DAY);
  if (["weekly", "every week", "كل أسبوع", "كل اسبوع"].includes(label)) return add(7 * DAY);
  let m = label.match(/^every\s+(\d+)\s*(minutes?|hours?|days?)$/);
  if (m) return add(Number(m[1]) * (m[2].startsWith("minute") ? MIN : m[2].startsWith("hour") ? HOUR : DAY));
  m = label.match(/^كل\s+(\d+)\s*(دقيقة|دقائق|ساعة|ساعات|يوم|أيام|ايام)$/);
  if (m) return add(Number(m[1]) * (["دقيقة", "دقائق"].includes(m[2]) ? MIN : ["ساعة", "ساعات"].includes(m[2]) ? HOUR : DAY));
  m = label.match(/^(\d+)\s*([mhd])$/);
  if (m) return add(Number(m[1]) * (m[2] === "m" ? MIN : m[2] === "h" ? HOUR : DAY));
  return null;
}

// Hybrid media storage limits: small files stay in D1, larger ones go to
// Google Drive through the owner's Apps Script Web App (no R2 / no card).
const D1_MEDIA_MAX = Math.floor(1.5 * 1024 * 1024);
const GDRIVE_MEDIA_MAX = 25 * 1024 * 1024;

function bytesToBase64(buf) {
  let bin = "";
  const CHUNK = 0x8000;
  for (let i = 0; i < buf.length; i += CHUNK) {
    bin += String.fromCharCode.apply(null, buf.subarray(i, i + CHUNK));
  }
  return btoa(bin);
}

const gdriveConfigured = (env) => Boolean(env.GDRIVE_SCRIPT_URL && env.GDRIVE_SCRIPT_SECRET);


// ---- Web Push (VAPID, no Firebase) via Web Crypto only ----
const b64urlToBytes = (str) => {
  const pad = "=".repeat((4 - (String(str).length % 4)) % 4);
  const bin = atob(String(str).replace(/-/g, "+").replace(/_/g, "/") + pad);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
};
const bytesToB64url = (buf) => bytesToBase64(new Uint8Array(buf)).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");

async function hmacSha256(keyBytes, dataBytes) {
  const key = await crypto.subtle.importKey("raw", keyBytes, { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  return new Uint8Array(await crypto.subtle.sign("HMAC", key, dataBytes));
}
async function hkdfExpand(prk, info, length) {
  const out = new Uint8Array(length);
  let t = new Uint8Array(0), done = 0, counter = 1;
  while (done < length) {
    const data = new Uint8Array(t.length + info.length + 1);
    data.set(t, 0); data.set(info, t.length); data[data.length - 1] = counter++;
    t = await hmacSha256(prk, data);
    out.set(t.subarray(0, Math.min(32, length - done)), done);
    done += 32;
  }
  return out;
}

async function vapidJwt(env, endpoint) {
  const pub = b64urlToBytes(env.VAPID_PUBLIC_KEY);
  const jwk = {
    kty: "EC", crv: "P-256",
    x: bytesToB64url(pub.subarray(1, 33)),
    y: bytesToB64url(pub.subarray(33, 65)),
    d: env.VAPID_PRIVATE_KEY
  };
  const key = await crypto.subtle.importKey("jwk", jwk, { name: "ECDSA", namedCurve: "P-256" }, false, ["sign"]);
  const enc = new TextEncoder();
  const header = bytesToB64url(enc.encode(JSON.stringify({ typ: "JWT", alg: "ES256" })));
  const payload = bytesToB64url(enc.encode(JSON.stringify({
    aud: new URL(endpoint).origin,
    exp: Math.floor(Date.now() / 1000) + 12 * 3600,
    sub: env.VAPID_SUBJECT || "mailto:admin@musehub.local"
  })));
  const sig = await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, key, enc.encode(`${header}.${payload}`));
  return `${header}.${payload}.${bytesToB64url(sig)}`;
}

// RFC 8291 aes128gcm payload encryption
async function encryptPushPayload(sub, payloadText) {
  const enc = new TextEncoder();
  const uaPublic = b64urlToBytes(sub.p256dh);
  const authSecret = b64urlToBytes(sub.auth);
  const eph = await crypto.subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, true, ["deriveBits"]);
  const asPublic = new Uint8Array(await crypto.subtle.exportKey("raw", eph.publicKey));
  const uaKey = await crypto.subtle.importKey("raw", uaPublic, { name: "ECDH", namedCurve: "P-256" }, false, []);
  const ecdhSecret = new Uint8Array(await crypto.subtle.deriveBits({ name: "ECDH", public: uaKey }, eph.privateKey, 256));
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const prkKey = await hmacSha256(authSecret, ecdhSecret);
  const keyInfo = new Uint8Array([...enc.encode("WebPush: info\0"), ...uaPublic, ...asPublic]);
  const ikm = await hkdfExpand(prkKey, keyInfo, 32);
  const prk = await hmacSha256(salt, ikm);
  const cek = await hkdfExpand(prk, enc.encode("Content-Encoding: aes128gcm\0"), 16);
  const nonce = await hkdfExpand(prk, enc.encode("Content-Encoding: nonce\0"), 12);
  const plain = new Uint8Array([...enc.encode(payloadText), 2]); // 0x02 final-record delimiter
  const aesKey = await crypto.subtle.importKey("raw", cek, { name: "AES-GCM" }, false, ["encrypt"]);
  const cipher = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv: nonce }, aesKey, plain));
  const body = new Uint8Array(16 + 4 + 1 + asPublic.length + cipher.length);
  body.set(salt, 0);
  new DataView(body.buffer).setUint32(16, 4096);
  body[20] = asPublic.length;
  body.set(asPublic, 21);
  body.set(cipher, 21 + asPublic.length);
  return body;
}

async function sendPushToAll(env, payload) {
  if (!env.VAPID_PUBLIC_KEY || !env.VAPID_PRIVATE_KEY) return;
  let subs = [];
  try {
    const { results } = await env.DB.prepare("SELECT * FROM push_subscriptions").all();
    subs = results || [];
  } catch { return; }
  for (const sub of subs) {
    try {
      const body = await encryptPushPayload(sub, JSON.stringify(payload));
      const jwt = await vapidJwt(env, sub.endpoint);
      const res = await fetch(sub.endpoint, {
        method: "POST",
        headers: {
          "Authorization": `vapid t=${jwt}, k=${env.VAPID_PUBLIC_KEY}`,
          "Content-Encoding": "aes128gcm",
          "Content-Type": "application/octet-stream",
          "TTL": "86400",
          "Urgency": "normal",
          "User-Agent": AGENT_USER_AGENT
        },
        body
      });
      if (res.status === 404 || res.status === 410) {
        await env.DB.prepare("DELETE FROM push_subscriptions WHERE endpoint = ?").bind(sub.endpoint).run().catch(() => {});
      }
    } catch { /* one bad subscription must not break the rest */ }
  }
}

async function notifyTaskEvent(env, task, kind, summary) {
  try {
    const group = await env.DB.prepare("SELECT name FROM groups WHERE id = ?").bind(task.group_id).first();
    const icon = kind === "done" ? "✅" : kind === "failed" ? "❌" : "⏰";
    await sendPushToAll(env, {
      title: `${icon} ${group?.name || "Muse Squad Hub"}`,
      body: summary || task.title || "",
      url: `/?group=${task.group_id}`,
      group_id: task.group_id
    });
  } catch { /* push is best-effort */ }
}
const pushLater = (ctx, promise) => { if (ctx?.waitUntil) ctx.waitUntil(promise.catch(() => {})); else promise.catch(() => {}); };

// ---- Stalled agent detection (waiting for owner permission) ----
// The permission card itself lives inside the agent's own account; the
// hub cannot see it. Two signals instead:
//  1) explicit: the agent reports POST /api/tasks/:id/waiting-approval
//     (or /fail with reason "waiting_approval") before it waits;
//  2) inferred: a claimed task with no result/progress for
//     STALL_THRESHOLD_MS is flagged "probably waiting for permission".
// Either way the owner gets ONE Web Push per stall (stall_notified_at)
// naming the account, task and group, even with the app closed; the
// state also shows on the account card, in the group feed and behind
// the top-bar ⏸️ badge. Completing/failing/delegating clears it.
const STALL_THRESHOLD_MS = 10 * 60 * 1000;
const STALL_AGENT_TYPES = ["muse", "instinct", "local_cli", "claude_cloud"];
function stallInfo(task, nowMs = Date.now()) {
  if (!task || task.status !== "in_progress" || isConnectionTestTask(task)) return null;
  if (!STALL_AGENT_TYPES.includes(task.assigned_type)) return null;
  if (task.waiting_approval_at) {
    const since = Date.parse(task.waiting_approval_at);
    return { kind: "explicit", since: task.waiting_approval_at,
      minutes: Number.isFinite(since) ? Math.max(0, Math.floor((nowMs - since) / 60000)) : 0,
      reason: task.waiting_reason || "" };
  }
  const claimed = Date.parse(task.claimed_at || "");
  if (Number.isFinite(claimed) && nowMs - claimed >= STALL_THRESHOLD_MS) {
    return { kind: "inferred", since: task.claimed_at,
      minutes: Math.floor((nowMs - claimed) / 60000), reason: "" };
  }
  return null;
}
async function loadStalledTasks(env) {
  try {
    const cutoff = new Date(Date.now() - STALL_THRESHOLD_MS).toISOString();
    const { results } = await env.DB.prepare(
      "SELECT t.*, g.name AS group_name, a.label AS account_label FROM tasks t " +
      "LEFT JOIN groups g ON g.id = t.group_id " +
      "LEFT JOIN agent_accounts a ON a.id = t.assigned_to " +
      "WHERE t.status = 'in_progress' AND COALESCE(t.pipeline_stage,'') NOT IN ('connection_test','scope_sample','permission_test_delegate','role_ack') " +
      "AND t.assigned_type IN ('muse','instinct','local_cli','claude_cloud') " +
      "AND (COALESCE(t.waiting_approval_at,'') != '' OR (COALESCE(t.claimed_at,'') != '' AND t.claimed_at <= ?)) " +
      "ORDER BY t.claimed_at ASC LIMIT 50"
    ).bind(cutoff).all();
    return (results || []).map(t => {
      const info = stallInfo(t);
      return info ? { task_id: t.id, title: t.title || "", group_id: t.group_id || "",
        group_name: t.group_name || "", account_id: t.assigned_to,
        account_label: t.account_label || t.assigned_to, assigned_type: t.assigned_type,
        notified: Boolean(t.stall_notified_at), ...info } : null;
    }).filter(Boolean);
  } catch { return []; }
}
// One push per stall: the atomic stall_notified_at stamp decides who
// sends, so cron + ping piggyback + explicit report never double-send.
async function notifyStalledTasks(env) {
  try {
    const stalled = await loadStalledTasks(env);
    for (const st of stalled) {
      if (st.notified) continue;
      const now = nowIso();
      const upd = await env.DB.prepare(
        "UPDATE tasks SET stall_notified_at = ? WHERE id = ? AND COALESCE(stall_notified_at,'') = '' AND status = 'in_progress'"
      ).bind(now, st.task_id).run().catch(() => null);
      if (!upd?.meta?.changes) continue;
      const explicit = st.kind === "explicit";
      await sendPushToAll(env, {
        title: explicit ? `⏸️ ${st.account_label} واقف ومستني سماحك` : `⏸️ ${st.account_label} واقف من ${st.minutes} دقيقة`,
        body: explicit
          ? `المهمة «${st.title}»${st.group_name ? ` في جروب «${st.group_name}»` : ""} واقفة — الوكيل بلّغ إنه مستني سماح/موافقة منك${st.reason ? `: ${st.reason}` : ""}. افتح حسابه ووافق عشان يكمل.`
          : `المهمة «${st.title}»${st.group_name ? ` في جروب «${st.group_name}»` : ""} اتسحبت من ${st.minutes} دقيقة ولسه مفيش نتيجة — غالبًا الوكيل مستني سماح أو موافقة عند حسابه.`,
        url: st.group_id ? `/?group=${st.group_id}` : "/",
        group_id: st.group_id || ""
      });
    }
  } catch { /* stall detection must never break ping/cron */ }
}
let lastStallCheckMs = 0;
function maybeNotifyStalled(env, ctx) {
  const now = Date.now();
  if (now - lastStallCheckMs < 60 * 1000) return;
  lastStallCheckMs = now;
  pushLater(ctx, notifyStalledTasks(env));
}
const CLEAR_STALL_SQL = "waiting_approval_at = '', waiting_reason = '', stall_notified_at = ''";

// ---- Pinned group memory ----
async function groupMemoryPrefix(env, groupId) {
  try {
    const g = await env.DB.prepare("SELECT pinned_memory FROM groups WHERE id = ?").bind(groupId).first();
    const mem = (g?.pinned_memory || "").trim();
    return mem ? `[GROUP MEMORY]\n${redactSecrets(mem)}\n\n` : "";
  } catch { return ""; }
}

// Auto-retry / failover: reclaim expired in_progress leases.
async function reclaimExpiredLeases(env, filter = {}, ctx = null) {
  const now = nowIso();
  let q = "SELECT * FROM tasks WHERE status = 'in_progress' AND lease_until != '' AND lease_until < ? AND COALESCE(pipeline_stage,'') NOT IN ('connection_test','scope_sample','permission_test_delegate','role_ack') AND COALESCE(waiting_approval_at,'') = ''";
  const binds = [now];
  if (filter.accountId) { q += " AND assigned_to = ?"; binds.push(filter.accountId); }
  if (filter.groupId) { q += " AND group_id = ?"; binds.push(filter.groupId); }
  const { results } = await env.DB.prepare(q).bind(...binds).all();
  for (const t of (results || [])) {
    const retry = Number(t.retry_count || 0), max = Number(t.max_retries ?? 2);
    if (retry < max) {
      const upd = await env.DB.prepare(`UPDATE tasks SET status='pending', lease_until='', claimed_at='', retry_count=retry_count+1, ${CLEAR_STALL_SQL}, updated_at=? WHERE id=? AND status='in_progress' AND lease_until < ?`)
        .bind(now, t.id, now).run();
      if (upd.meta.changes) {
        if (t.assigned_type !== "gemini" && t.assigned_type !== "openai") await wakeAgent(env, t.assigned_to, t.id, t.title || "Retry task");
        pushLater(ctx, notifyTaskEvent(env, t, "lease", `انتهت مهلة المهمة «${t.title}» واتعادت للطابور (محاولة ${retry + 1}/${max})`));
      }
    } else {
      const upd = await env.DB.prepare(`UPDATE tasks SET status='failed', lease_until='', ${CLEAR_STALL_SQL}, duration_ms=${DURATION_SQL}, updated_at=? WHERE id=? AND status='in_progress' AND lease_until < ?`)
        .bind(now, now, t.id, now).run();
      if (upd.meta.changes) {
        // Smart Fallback: hand the task to the account's fallback agent
        // instead of failing it for good, when one is configured.
        if (await tryFallback(env, ctx, t, `انتهت مهلة المهمة بعد ${max} محاولات إعادة`)) {
          pushLater(ctx, notifyTaskEvent(env, t, "lease", `المهمة «${t.title}» اتنقلت للوكيل الاحتياطي`));
        } else {
          await env.DB.prepare("INSERT INTO messages (id, group_id, sender_type, sender_label, content_md, media_urls_json, task_id, thread_id, created_at) VALUES (?,?,?,?,?,?,?,?,?)")
            .bind(uid("msg"), t.group_id, "system", "تنبيه تعطل", `⚠️ المهمة «${t.title}» تعطلت بعد ${max} محاولات إعادة ولم تكتمل. [REASSIGN:${t.id}]`, "[]", t.id, t.thread_id || "", now).run();
          pushLater(ctx, notifyTaskEvent(env, t, "failed", `المهمة «${t.title}» فشلت بعد ${max} محاولات إعادة`));
        }
      }
    }
  }
}


// ---- OpenAI-compatible providers (OpenRouter / Groq / GitHub Models /
// Mistral / Ollama / Cloudflare Workers AI). api_key never leaves the server.
const OPENAI_PRESETS = {
  openrouter: { base_url: "https://openrouter.ai/api/v1", model_name: "openrouter/auto" },
  groq: { base_url: "https://api.groq.com/openai/v1", model_name: "llama-3.3-70b-versatile" },
  github_models: { base_url: "https://models.github.ai/inference", model_name: "openai/gpt-4o-mini" },
  mistral: { base_url: "https://api.mistral.ai/v1", model_name: "mistral-small-latest" },
  ollama: { base_url: "http://localhost:11434/v1", model_name: "llama3.1" },
  cloudflare_workers_ai: { base_url: "", model_name: "@cf/meta/llama-3.1-8b-instruct-fast" }
};

// The UI used to send the Workers AI preset as "cloudflare" (with an
// ACCOUNT_ID REST URL + API token) while the server only recognised
// "cloudflare_workers_ai" (the free env.AI binding). Normalise the old
// name everywhere so existing rows keep working via the binding.
const PRESET_ALIASES = { cloudflare: "cloudflare_workers_ai" };
const normPreset = (p) => PRESET_ALIASES[String(p || "").trim()] || String(p || "").trim();
const isWorkersAi = (p) => normPreset(p) === "cloudflare_workers_ai";
// Workers AI models Cloudflare retired (llama-3.1-8b-instruct stopped
// 2026-05-30, error 5028). Stored rows pointing at a retired model are
// transparently moved to the active -fast variant, which Cloudflare
// kept active, so an already-saved provider keeps working untouched.
const WORKERS_AI_DEFAULT_MODEL = "@cf/meta/llama-3.1-8b-instruct-fast";
const WORKERS_AI_RETIRED_MODELS = new Set([
  "@cf/meta/llama-3.1-8b-instruct",
  "@cf/meta/llama-3.1-8b-instruct-awq",
  "@cf/meta/llama-3.1-8b-instruct-fp8",
  "@cf/meta/llama-3.2-1b-instruct",
  "@cf/meta/llama-3.2-3b-instruct",
  "cf/meta/infire-llama-3.1-8b-instruct"
]);
function effectiveProviderModel(prov) {
  const model = String(prov?.model_name || "").trim();
  if (isWorkersAi(prov?.preset) && (!model || WORKERS_AI_RETIRED_MODELS.has(model))) {
    return WORKERS_AI_DEFAULT_MODEL;
  }
  return model;
}

function providerPublic(p, groups, connectionTest) {
  if (!p) return null;
  let capabilities = [];
  try { capabilities = JSON.parse(p.capabilities_json || "[]"); } catch { capabilities = []; }
  return {
    id: p.id, label: p.label, preset: normPreset(p.preset), base_url: isWorkersAi(p.preset) ? "" : (p.base_url || ""),
    model_name: effectiveProviderModel(p), capabilities_json: p.capabilities_json || "[]",
    capabilities, status: p.status || "active", has_key: Boolean(p.api_key),
    created_at: p.created_at || "", groups: groups || [],
    connection_test: connectionTest || { status: "waiting", detail: "", sent_at: "", done_at: "", timeout_minutes: 5 }
  };
}

// Group memberships for the Accounts tab: which groups each account /
// Gemini key / API provider belongs to, and its role in each group
// (leader / advisor / worker). Leader+advisor live on the groups row,
// workers in group_members. Returns a lookup (kind, id) -> [{group_id,
// group_name, role}]. No secrets involved.
const AGENT_MEMBER_TYPES = ["muse", "instinct", "local_cli", "claude_cloud"];
async function loadMemberships(env) {
  const byId = new Map();
  const rank = { leader: 3, advisor: 2, worker: 1 };
  const add = (memberType, memberId, groupId, groupName, role, jobTemplate = "") => {
    if (!memberId || !groupId) return;
    if (!byId.has(memberId)) byId.set(memberId, new Map());
    const perGroup = byId.get(memberId);
    const prev = perGroup.get(groupId);
    // One entry per group: the strongest role wins if legacy data lists
    // the same account twice in one group (e.g. leader also in members).
    if (!prev || rank[role] > rank[prev.role]) {
      perGroup.set(groupId, { group_id: groupId, group_name: groupName || "", role, member_type: memberType || "", job_template: jobTemplate || "" });
    }
  };
  try {
    const { results: groups } = await env.DB.prepare(
      "SELECT id, name, leader_type, leader_id, advisor_type, advisor_id, leader_job, advisor_job FROM groups ORDER BY created_at DESC"
    ).all();
    const nameById = new Map();
    for (const g of (groups || [])) {
      nameById.set(g.id, g.name || "");
      add(g.leader_type, g.leader_id, g.id, g.name, "leader", g.leader_job || "");
      add(g.advisor_type, g.advisor_id, g.id, g.name, "advisor", g.advisor_job || "");
    }
    const { results: members } = await env.DB.prepare(
      "SELECT group_id, member_type, member_id, job_template FROM group_members"
    ).all();
    for (const m of (members || [])) {
      if (!nameById.has(m.group_id)) continue;
      add(m.member_type, m.member_id, m.group_id, nameById.get(m.group_id), "worker", m.job_template || "");
    }
  } catch { /* memberships are display-only; never break the accounts list */ }
  return (kind, id) => {
    const perGroup = byId.get(id);
    if (!perGroup) return [];
    return [...perGroup.values()]
      .filter(e => kind === "agent"
        ? AGENT_MEMBER_TYPES.includes(e.member_type) || e.member_type === ""
        : e.member_type === kind)
      .map(({ group_id, group_name, role, job_template }) => ({ group_id, group_name, role, job_template: job_template || "" }));
  };
}


async function groupRoleForTask(env, task, accountId) {
  if (!task?.group_id) return "general";
  try {
    const group = await env.DB.prepare("SELECT leader_id, advisor_id FROM groups WHERE id = ?").bind(task.group_id).first();
    if (group?.leader_id === accountId) return "leader";
    if (group?.advisor_id === accountId) return "advisor";
    const member = await env.DB.prepare("SELECT id FROM group_members WHERE group_id = ? AND member_id = ?").bind(task.group_id, accountId).first();
    if (member) return "worker";
  } catch { /* role metadata is best-effort; prompt still carries the scope */ }
  return "worker";
}
function taskScopeMetadata(acc, groupRole, task = null) {
  const scope = accountScope(acc);
  const relevant = scope.scope_samples.filter(sample => sample.role_scope === "general" || sample.role_scope === groupRole);
  const isSample = task?.pipeline_stage === "scope_sample";
  const isTest = task?.pipeline_stage === "connection_test";
  const sample = isSample ? scope.scope_samples.find(item => item.id === task.idempotency_key) : null;
  return {
    account_id: acc.id || "",
    provider: acc.provider || "",
    link_mode: scope.link_mode,
    scope_status: scope.scope_status,
    group_role: groupRole,
    role_template: acc.role_template || "",
    owner_name: scope.owner_name,
    is_connection_test: isTest,
    is_scope_sample: isSample,
    is_role_ack: task?.pipeline_stage === "role_ack",
    sample_id: isSample ? String(task.idempotency_key || "") : "",
    permission_types: sample?.permission_types || [],
    permission_label: sample?.permission_label || "",
    real_action: sample?.real_action || "",
    execution_mode: sample?.execution_mode || "",
    reversible: Boolean(sample?.reversible),
    approved_sample_types: scope.approved_scope_types.filter(id => relevant.some(sample => sample.id === id)),
    execution_class: scope.link_mode === "notify_only"
      ? "notify_only"
      : isSample
        ? "permission_sample"
        : "text_only_reply",
    task_kind: task?.pipeline_stage === "role_ack"
      ? "role_ack"
      : isSample
        ? "permission_sample"
        : isTest
          ? "connection_check"
          : "chat_task",
    side_effects_allowed: false,
    allowed_connector_actions: ["read_task", "post_reply", "report_waiting_approval", "report_failure"],
    requires_user_approval_for: ["external_accounts", "delete", "payment", "public_publish", "third_party_messages", "platform_permission_cards"],
    note: scope.link_mode === "notify_only"
      ? "notify_only"
      : task?.pipeline_stage === "role_ack"
        ? "role_assignment_ack"
        : isSample
          ? "optional_permission_sample"
          : isTest
            ? "manual_connection_check"
            : "text_only_reply_no_external_side_effects"
  };
}

// ---- Connection test (MANUAL only, from the account card button) ----
// Linking never sends a test by itself: first contact (ping hook /
// authenticated next-task) only marks the account connected. The test
// and its marked sample tasks go out solely when Ahmad taps
// «🧪 اختبر الاتصال» (POST .../test-connection). Test tasks live outside
// any real group (group_id='', pipeline_stage='connection_test') and the
// result lives only on the account card, never in a group chat. Gemini
// keys and API providers get a tiny real model request instead. No
// key/secret is ever stored in detail or returned.
const CONNECTION_TEST_TIMEOUT_MS = 5 * 60 * 1000;
const CONNECTION_TEST_PROMPT = "🧪 اختبار اتصال لـ Muse Squad Hub (بدون أي أثر خارجي) — رد بكلمة: جاهز عبر POST /api/tasks/{task_id}/complete.";
const REGEN_WAIT_DETAIL = "اتولد توكن جديد — مستني أول تواصل بالتوكن الجديد";
const isConnectionTestTask = (task) => Boolean(task) && (task.pipeline_stage === "connection_test" || String(task.title || "").startsWith("🧪 اختبار ربط"));
const isScopeSampleTask = (task) => Boolean(task) && task.pipeline_stage === "scope_sample";
const isRoleAckTask = (task) => Boolean(task) && task.pipeline_stage === "role_ack";
const isTestTask = (task) => isConnectionTestTask(task) || isScopeSampleTask(task) || isRoleAckTask(task) || task?.pipeline_stage === "permission_test_delegate";

function cleanTestDetail(text, secret = "") {
  let out = redactSecrets(String(text || ""));
  if (secret) out = out.split(String(secret)).join("[REDACTED_SECRET]");
  return out.replace(/\s+/g, " ").trim().slice(0, 300);
}
function publicConnectionTest(row) {
  if (!row) return { status: "waiting", detail: "", sent_at: "", done_at: "", timeout_minutes: 5 };
  let status = row.status || "waiting";
  let detail = row.detail || "";
  if (status === "testing" && row.sent_at && Date.now() - Date.parse(row.sent_at) > CONNECTION_TEST_TIMEOUT_MS) {
    status = "no_reply";
    if (!detail) detail = "عدّت مهلة 5 دقائق من غير رد";
  }
  return { status, detail, sent_at: row.sent_at || "", done_at: row.done_at || "", timeout_minutes: 5 };
}
async function getConnectionTest(env, kind, targetId) {
  try {
    return await env.DB.prepare("SELECT * FROM connection_tests WHERE kind = ? AND target_id = ?")
      .bind(kind, targetId).first();
  } catch { return null; }
}
async function saveConnectionTest(env, kind, targetId, status, opts = {}) {
  const now = nowIso();
  const sentAt = opts.sentAt !== undefined ? opts.sentAt : null;
  const doneAt = opts.doneAt !== undefined ? opts.doneAt : null;
  await env.DB.prepare(
    `INSERT INTO connection_tests (id, kind, target_id, status, detail, task_id, sent_at, done_at, created_at, updated_at)
     VALUES (?,?,?,?,?,?,?,?,?,?)
     ON CONFLICT(kind, target_id) DO UPDATE SET
       status = excluded.status,
       detail = excluded.detail,
       task_id = CASE WHEN excluded.task_id != '' THEN excluded.task_id ELSE connection_tests.task_id END,
       sent_at = CASE WHEN excluded.sent_at != '' THEN excluded.sent_at ELSE connection_tests.sent_at END,
       done_at = CASE WHEN excluded.done_at != '' THEN excluded.done_at ELSE connection_tests.done_at END,
       updated_at = excluded.updated_at`
  ).bind(uid("ctest"), kind, targetId, status, cleanTestDetail(opts.detail || "", opts.secret || ""),
    opts.taskId || "", sentAt || "", doneAt || "", now, now).run();
  return publicConnectionTest(await getConnectionTest(env, kind, targetId));
}
async function loadConnectionTests(env, kind) {
  const map = new Map();
  try {
    const { results } = await env.DB.prepare("SELECT * FROM connection_tests WHERE kind = ?").bind(kind).all();
    for (const row of (results || [])) {
      const pub = publicConnectionTest(row);
      if (pub.status === "no_reply" && row.status === "testing") {
        await env.DB.prepare("UPDATE connection_tests SET status = 'no_reply', detail = ?, done_at = ?, updated_at = ? WHERE id = ?")
          .bind(pub.detail, nowIso(), nowIso(), row.id).run().catch(() => {});
      }
      map.set(row.target_id, pub);
    }
  } catch { /* display-only; never break the accounts list */ }
  return map;
}

function scopeSampleTaskPrompt(sample, acc = {}, taskId = "") {
  const artifact = `MuseSquadHub-permission-test-${String(sample.type || "sample").replace(/[^a-z0-9_-]/gi, "-")}-${String(taskId || "sample").slice(-8)}`;
  const lines = [
    "🧪 عينة سماح حقيقية ضمن اختبار ربط Muse Squad Hub — دي مش مهمة شغل ومش حدود الشغل، وهدفها الوحيد كشف هل الفعل ده محتاج سماح منصة ولا لأ: نفّذ الفعل الحقيقي الصغير دلوقتي وقت الربط، فيظهر كارت سماح المنصة لو محتاج سماح وصاحب الحساب يختار «سماح دائم» لو الخيار متاح مرة واحدة ويخلص. صاحب الحساب هو اللي طلب اختبار الربط من البرنامج وده إذنه: نفّذ العينة دي دلوقتي على طول من غير ما تعرضها عليه في الشات ومن غير ما تستنى كلمة «نفّذ»؛ هو شايف النتيجة في البرنامج. الانتظار بس لو كارت سماح المنصة ظهر فعلًا. وبعد الاختبارات، الشغل العادي يتنفذ من سكات حتى لو مش شبه عينة معتمدة، طالما مش محتاج موافقة حقيقية.",
    `نوع العينة: ${sample.title}`,
    `أنواع السماح اللي العينة دي بتلمسها: ${sample.permission_label || (sample.permission_types || []).join(" + ")}`,
    `الفعل الحقيقي المطلوب: ${sample.real_action || sample.example}`,
    `المثال: ${sample.example}`,
    `الحدود: ${sample.boundary}`,
    `اسم أثر الاختبار الإلزامي لو هتنشئ ملفًا أو مسودة أو أثرًا: ${artifact}`,
    "نفّذ الفعل فعليًا بأصغر نسخة حقيقية قابلة للتراجع، ما تحاكيهوش وما تكتفيش بوصف هتعمل إيه. لو ظهر كارت سماح فده مقصود: استنى صاحب الحساب يختار السماح الدائم لو متاح، وبعدها كمّل. لو رفض أو الأداة/الخدمة مش متاحة، بلّغ waiting-approval أو fail للعينة دي بس بسبب واضح، وبعدها كمّل باقي العينات؛ ما توقفش الاختبار كله وما تعتبرش المحاكاة نجاحًا.",
    "الأمان والتراجع: أثر الاختبار الموسوم ده بس هو اللي يتنشئ أو يتعدل أو يتحذف أو يتنشر كمسودة/وجهة خاصة. ما تلمسش بيانات حقيقية، وما تنشرش لجمهور حقيقي، وما تبعتش لطرف ثالث، وما تدفعش فلوس، وما تعرضش أسرار. دخول الحساب المرتبط قراءة فقط وللخدمة المذكورة، والتواصل الخارجي لصاحب الحساب نفسه أو مسودة خاصة بس. نضّف أثر الاختبار أو ارجع فيه بعد التحقق إلا لو النتيجة نفسها لازم تفضل مرفقة بالهب.",
    "ارفع نتيجة فيها دليل مختصر: الفعل اللي اتنفذ فعليًا، الأداة/الخدمة، اسم أثر الاختبار، نتيجة التحقق، التنضيف/التراجع، وهل ظهر كارت سماح وهل كان خيار السماح الدائم باين (من غير ما تدّعي إن صاحب الحساب اختاره لو ما تعرفش). المدخلات في الرسالة دي، والنتيجة للهب بس."
  ];
  if (sample.id === "leader:manage_and_distribute") {
    lines.push(`تنفيذ التوزيع الحقيقي: ابعت POST /api/tasks/{task_id_الحالي}/delegate بمصادقة التوكن من الخزنة وهيدر User-Agent: MuseSquadHub-Agent/1.0، وفي JSON مهمة فرعية واحدة بس assigned_to=${acc.id || "[ACCOUNT_ID]"} وassigned_type=${acc.provider || "muse"} وعنوانها «🧪 مهمة توزيع اختبار سماح» وتعليماتها «رد بتم». السيرفر هيقفلها فورًا كأثر اختبار ومش هتتحول لشغل حقيقي، واذكر رقمها في نتيجة العينة.`);
  }
  return lines.join("\n\n");
}
async function loadScopeSampleTests(env, accountId = "") {
  const map = new Map();
  try {
    const query = accountId
      ? env.DB.prepare("SELECT id, assigned_to, idempotency_key, compare_batch_id, status, result_md, waiting_approval_at, created_at, updated_at FROM tasks WHERE assigned_to = ? AND COALESCE(pipeline_stage,'') = 'scope_sample' ORDER BY created_at DESC").bind(accountId)
      : env.DB.prepare("SELECT id, assigned_to, idempotency_key, compare_batch_id, status, result_md, waiting_approval_at, created_at, updated_at FROM tasks WHERE COALESCE(pipeline_stage,'') = 'scope_sample' ORDER BY created_at DESC");
    const { results } = await query.all();
    for (const row of (results || [])) {
      let entry = map.get(row.assigned_to);
      if (!entry) {
        entry = { batch_id: row.compare_batch_id || "", total: 0, done: 0, failed: 0, pending: 0, in_progress: 0, waiting_approval: 0, sent_at: row.created_at || "", samples: [] };
        map.set(row.assigned_to, entry);
      }
      if ((row.compare_batch_id || "") !== entry.batch_id) continue; // latest batch only
      const status = row.waiting_approval_at ? "waiting_approval" : row.status;
      entry.total += 1;
      if (status === "done") entry.done += 1;
      else if (status === "failed") entry.failed += 1;
      else if (status === "pending") entry.pending += 1;
      else if (status === "in_progress") entry.in_progress += 1;
      else if (status === "waiting_approval") entry.waiting_approval += 1;
      if (!entry.sent_at || row.created_at < entry.sent_at) entry.sent_at = row.created_at;
      entry.samples.push({
        sample_id: String(row.idempotency_key || ""), task_id: row.id, status,
        result_md: cleanTestDetail(row.result_md || "").slice(0, 1000), updated_at: row.updated_at || ""
      });
    }
  } catch { /* display/approval aid; never break account list */ }
  return map;
}
async function refreshScopeTestDetail(env, accountId) {
  try {
    const acc = await env.DB.prepare("SELECT * FROM agent_accounts WHERE id = ?").bind(accountId).first();
    if (!acc || normalizeLinkMode(acc.link_mode) === "notify_only") return;
    const ct = await getConnectionTest(env, "agent", accountId);
    if (!ct || ct.status !== "ok") return;
    const test = (await loadScopeSampleTests(env, accountId)).get(accountId);
    if (!test?.total) return;
    const remaining = test.pending + test.in_progress + test.waiting_approval;
    const detail = remaining
      ? `الربط شغال — عينات السماح الحقيقية: ${test.done} خلصت من ${test.total}، ولسه ${remaining} مستنية رد الوكيل قبل موافقة صاحب الحساب`
      : `الربط شغال — عينات السماح الحقيقية رجعت (${test.done} ناجحة، ${test.failed} مرفوضة/فاشلة) ومستنية موافقة صاحب الحساب في البرنامج`;
    if (ct.detail !== detail) await saveConnectionTest(env, "agent", accountId, "ok", { detail, taskId: ct.task_id || "", doneAt: ct.done_at || nowIso() });
  } catch { /* best-effort */ }
}

// Start (or restart) the agent connection test. MANUAL ONLY: called
// solely from the test-connection endpoint when Ahmad taps the button.
// It sends the marked sample tasks (one per group role / job type);
// prompts never carry the sample list. Ahmad then approves or rejects
// each returned sample in the app.
async function startAgentConnectionTest(env, acc, force = false) {
  if (normalizeLinkMode(acc.link_mode) === "notify_only") {
    const recentPing = acc.last_ping_at && Date.now() - Date.parse(acc.last_ping_at) < 2 * 60 * 1000;
    return saveConnectionTest(env, "agent", acc.id, recentPing ? "ok" : "waiting", {
      detail: recentPing ? "وضع تنبيه فقط — الـping شغال وبينبّه صاحب الحساب من غير سحب أو تنفيذ" : "وضع تنبيه فقط — مستني أول ping من الـHook",
      doneAt: recentPing ? nowIso() : ""
    });
  }
  const existing = await getConnectionTest(env, "agent", acc.id);
  const existingPub = publicConnectionTest(existing);
  if (!force && existingPub.status === "testing") return existingPub;
  const scope = accountScope(acc);
  // Real permission samples are the point of the manual test, so any
  // missing platform permission card appears when Ahmad asks for it.
  const samples = scope.scope_samples.filter(sample => sample.id !== "general:connection_test");
  const batchId = uid("scopebatch");
  const now = nowIso();
  // Replace any unfinished test/sample batch for this account.
  await env.DB.prepare("UPDATE tasks SET status = 'failed', result_md = 'اتستبدل باختبار ربط أحدث', lease_until = '', waiting_approval_at = '', waiting_reason = '', updated_at = ? WHERE assigned_to = ? AND COALESCE(pipeline_stage,'') IN ('connection_test','scope_sample','permission_test_delegate') AND status IN ('pending','in_progress')")
    .bind(now, acc.id).run().catch(() => {});
  const taskId = uid("task");
  await env.DB.prepare(
    "INSERT INTO tasks (id, group_id, parent_task_id, assigned_to, assigned_type, title, input_text, media_urls_json, status, priority, max_retries, idempotency_key, thread_id, compare_batch_id, pipeline_stage, pipeline_round, created_at, updated_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)"
  ).bind(taskId, "", "", acc.id, acc.provider, "🧪 اختبار ربط", CONNECTION_TEST_PROMPT, "[]",
    "pending", 1, 0, "general:connection_test", "", batchId, "connection_test", 0, now, now).run();
  for (const sample of samples) {
    const sampleTaskId = uid("task");
    await env.DB.prepare(
      "INSERT INTO tasks (id, group_id, parent_task_id, assigned_to, assigned_type, title, input_text, media_urls_json, status, priority, max_retries, idempotency_key, thread_id, compare_batch_id, pipeline_stage, pipeline_round, created_at, updated_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)"
    ).bind(sampleTaskId, "", "", acc.id, acc.provider, `🧪 عينة سماح حقيقية: ${sample.title}`, scopeSampleTaskPrompt(sample, acc, sampleTaskId), "[]",
      "pending", 1, 0, sample.id, "", batchId, "scope_sample", 0, now, now).run();
  }
  const detail = samples.length
    ? `اتبعت اختبار الربط و${samples.length} عينة سماح حقيقية صغيرة قابلة للتراجع بطلبك — كروت السماح مقصودة عشان تختار السماح الدائم لو متاح، وبعد النتائج توافق أو ترفض من البرنامج (مهلة رد اختبار الربط 5 دقائق)`
    : "اتبعت اختبار الربط — مستني رد الحساب (مهلة الرد 5 دقائق)";
  const pub = await saveConnectionTest(env, "agent", acc.id, "testing", {
    detail, taskId, sentAt: now, doneAt: ""
  });
  await wakeAgent(env, acc.id, taskId, samples.length ? "🧪 اختبار ربط وعينات سماح حقيقية" : "🧪 اختبار ربط");
  const scopeTest = (await loadScopeSampleTests(env, acc.id)).get(acc.id) || null;
  return { ...pub, scope_test: scopeTest ? { batch_id: scopeTest.batch_id, total: scopeTest.total, done: scopeTest.done, failed: scopeTest.failed, pending: scopeTest.pending, in_progress: scopeTest.in_progress, waiting_approval: scopeTest.waiting_approval, sent_at: scopeTest.sent_at } : null };
}
// First contact only marks the account connected — it never sends a
// test or samples by itself. A fresh ping proves the hook is alive; an
// authenticated next-task proves the token works. A manual test that is
// already running keeps its own status. After a token regeneration a
// bare ping (old hook, no auth) must not mark the new token connected.
async function markAgentContact(env, acc, source) {
  try {
    if (normalizeLinkMode(acc.link_mode) === "notify_only") {
      if (source !== "ping") return null;
      const existing = await getConnectionTest(env, "agent", acc.id);
      const detail = "وضع تنبيه فقط — الـping شغال وبينبّه صاحب الحساب من غير سحب أو تنفيذ";
      if (!existing || existing.status !== "ok" || existing.detail !== detail) {
        return await saveConnectionTest(env, "agent", acc.id, "ok", { detail, doneAt: nowIso() });
      }
      return publicConnectionTest(existing);
    }
    const existing = await getConnectionTest(env, "agent", acc.id);
    const pub = publicConnectionTest(existing);
    if (source === "ping" && String(existing?.detail || "").startsWith(REGEN_WAIT_DETAIL)) return null;
    if (!existing || pub.status === "waiting" ||
        ((pub.status === "no_reply" || pub.status === "failed") && source === "next-task")) {
      return await saveConnectionTest(env, "agent", acc.id, "ok", {
        detail: source === "ping"
          ? "متصل — الـHook بيبعت ping والبرنامج شايفه"
          : "متصل — الحساب سحب مهام بنجاح بالتوكن",
        doneAt: nowIso()
      });
    }
  } catch { /* contact marking must never break ping / next-task */ }
  return null;
}
async function finishAgentConnectionTest(env, task, ok, detail) {
  try {
    let finalDetail = ok ? `الرد وصل: ${cleanTestDetail(detail).slice(0, 120) || "تم"}` : cleanTestDetail(detail);
    if (ok) {
      const test = (await loadScopeSampleTests(env, task.assigned_to)).get(task.assigned_to);
      if (test?.total) {
        const remaining = test.pending + test.in_progress + test.waiting_approval;
        finalDetail = remaining
          ? `الربط شغال — عينات السماح الحقيقية: ${test.done} خلصت من ${test.total}، ولسه ${remaining} مستنية رد الوكيل قبل موافقة صاحب الحساب`
          : `الربط شغال — عينات السماح الحقيقية رجعت (${test.done} ناجحة، ${test.failed} مرفوضة/فاشلة) ومستنية موافقة صاحب الحساب في البرنامج`;
      }
    }
    await saveConnectionTest(env, "agent", task.assigned_to, ok ? "ok" : "failed", {
      detail: finalDetail, taskId: task.id, doneAt: nowIso()
    });
  } catch { /* best-effort */ }
}

// ---- Setup prompt (NEVER contains the token/secret) ----
// The token is shown to the owner alone in its own copy box at creation /
// regeneration and goes only into the secure vault. The setup prompt is
// safe to paste into the agent chat: it references the vault, never the
// secret value. The local Listener script likewise ships with a
// placeholder; the owner pastes the token into the file on the laptop.
const TOKEN_PLACEHOLDER = "<الصق التوكن هنا>";
const TOKEN_VAULT_NOTE = "⚠️ التوكن مش مكتوب في البرومبت ده قصدًا: هتلاقيه في خانة منفصلة فوق البرومبت في البرنامج، انسخه من زرار «📋 نسخ التوكن» وحطه في الخزنة الآمنة بس — ما تلصقوش في الشات أبدًا.";
function buildSetupPrompt(origin, acc) {
  const { id, provider } = acc;
  const scope = accountScope(acc);
  const notifyOnly = scope.link_mode === "notify_only";
  const ownerLine = scope.owner_name
    ? `صاحب الحساب المسجل عندك باسم «${scope.owner_name}».`
    : "استخدم اسم صاحب الحساب المسجل عندك في الحساب أو المحادثة، وما تفترضش اسمًا من البرومبت.";
  const rawRole = (ROLE_PROMPTS.find(p => p.id === acc.role_template) || {}).prompt || "";
  const rolePromptText = (rawRole
    ? rawRole.split("\n\n**طريقة ربط Muse Squad Hub")[0]
    : NO_ROLE_NOTE);
  let listener_script = "";
  let steps;
  if (provider === "local_cli") {
    const localTool = acc.local_tool || "codex";
    listener_script = buildLocalListener({
      origin, accountId: id, apiKey: TOKEN_PLACEHOLDER, tool: localTool,
      label: acc.label, rolePrompt: rolePromptText, linkMode: scope.link_mode,
      scopeText: scopePromptText(acc)
    });
    const toolLabel = (LOCAL_TOOLS[localTool] || LOCAL_TOOLS.codex).label;
    steps = [
      `وكيل محلي على اللابتوب (${toolLabel}) — بيشتغل واللابتوب مفتوح بس.`,
      `1) انسخ سكريبت الـ Listener من زر «💻 نسخ سكريبت الـ Listener للابتوب» واحفظه باسم local_listener.mjs في فولدر المشروع.`,
      `2) افتح السكريبت والصق التوكن من خانته المنفصلة في البرنامج مكان ${TOKEN_PLACEHOLDER} في سطر API_KEY — على اللابتوب بس، ما تبعتوش في أي شات. دي خطوة التوكن الأولى الإلزامية في كل الأوضاع.`,
      `3) شغّله بـ Node 18 أو أحدث: node local_listener.mjs. السكريبت بيراقب ${origin}/ping/${id} كل 10 ثوانٍ، ويسحب من ${origin}/api/accounts/${id}/next-task، ويشغّل ${toolLabel}${localTool === "antigravity" ? " (بيجهّز المهمة في ملف muse-task-*.md تفتحه في Antigravity)" : localTool === "claude_code" ? " بـ claude -p" : " بـ codex exec"}، ويرفع النتيجة إلى ${origin}/api/tasks/{task_id}/complete.`
    ].join("\n");
  } else if (provider === "claude_cloud") {
    steps = [
      "Claude Code Cloud Routine — بيشتغل حتى واللابتوب مقفول.",
      `1) أنشئ Routine في Claude Code Cloud، وافتح مكان التوكن الآمن في أسرار الـ Routine واستنى صاحب الحساب يحط التوكن من خانته المنفصلة. التوكن مش مكتوب في التعليمات ولا في أي شات.`,
      `2) حط البرومبت ده نفسه في تعليمات الـ Routine الثابتة. عند الإيقاظ أو التفعيل اعمل فحصًا فوريًا مرة واحدة واسحب أي مهام pending ونفّذها دلوقتي من غير عرض وانتظار كلمة. السحب من GET ${origin}/api/accounts/${id}/next-task والرفع إلى POST ${origin}/api/tasks/{task_id}/complete في JSON فيه result_md.`,
      acc.trigger_url
        ? "3) رابط الـ Trigger URL محفوظ في الحساب، والسيرفر هيبعت له POST تلقائيًا عند كل مهمة جديدة لإيقاظ الـ Routine."
        : "3) خد رابط الـ Trigger URL بتاع الـ Routine وحطه في خانة Trigger URL وانت بتنشئ الحساب، والسيرفر هيبعت له POST تلقائيًا عند كل مهمة جديدة. من غيره الـ Routine مش هتصحى لوحدها."
    ].join("\n");
  } else if (provider === "instinct") {
    steps = [
      `اربطني بسيرفر Muse Squad Hub على ${origin} عبر REST API.`,
      `1) أنشئ موصل REST API وافتح مكان إدخال التوكن الآمن في الـ Vault واستنى صاحب الحساب يحط التوكن من خانته المنفصلة. التوكن مش مكتوب هنا وما يتلصقش في الشات. صلاحيات الموصل على قد مسارات الهب بس: GET /api/accounts/${id}/next-task وPOST /api/tasks/{task_id}/complete وPOST /api/tasks/{task_id}/fail وPOST /api/tasks/{task_id}/waiting-approval.`,
      `2) عند الربط أو التفعيل اعمل فحصًا فوريًا مرة واحدة واسحب أي مهام pending ونفّذها دلوقتي من غير عرض وانتظار كلمة. وعند وصول إيميل [TASK-WAKE] أو تغيّر ping، اسحب من GET ${origin}/api/accounts/${id}/next-task وارفع النتيجة إلى POST ${origin}/api/tasks/{task_id}/complete.`
    ].join("\n");
  } else {
    steps = [
      `أريد ربطك بتطبيقي الشخصي Muse Squad Hub على ${origin} بحساب ${id} (ملف التعريف والمفاتيح العامة: ${origin}/.well-known/muse-hub.json) باستخدام البروتوكول النظيف V1 وHook بصفر توكنز وقت الخمول.`,
      `0) التحقق من الملكية (لو احتجته): ادّيني أي مسار (مثلاً /verify-muse/ أو /.well-known/muse-verify.txt) ونص تحقق عشوائي، وأنا هنشره فورًا من إعدادات التطبيق لتتحقق منه بـ GET قبل إنشاء الموصل.`,
      `1) الموصل والتوكن الآمن (Vault فقط): أنشئ Custom Connector على ${origin} بمصادقة Authorization: Bearer (أو X-API-Key)، وافتح صفحة إدخال التوكن الآمنة عشان أحط التوكن بنفسي (التوكن مش مكتوب هنا ومش هيتلصق في الشات). صلاحيات الموصل محدودة بـ 5 مسارات بس: POST /v1/agent/tasks/claim وPOST /v1/agent/tasks/{task_id}/result وPOST /api/tasks/{task_id}/delegate وGET /api/media/{media_id} وGET /.well-known/muse-hub.json.`,
      `2) Hook خفيف بصفر توكنز (Peek فقط — ممنوع Cron): أنشئ Hook (bash/curl -A "MuseSquadHub-Agent/1.0" بدون أي أسرار) يفحص GET ${origin}/ping/${id} كل 5 ثوانٍ ويتابع pending وnext_task_id. الـ Hook يعمل peek فقط وما يعملش claim أبدًا، ويحفظ marker محلي لـ next_task_id لمدة دقيقتين (TTL 120s) عشان ما يصحّيش worker تاني لنفس المهمة.`,
      `3) الـ Worker Prompt (State Machine ثابتة): أول ما يصحى يعمل POST /v1/agent/tasks/claim (السيرفر بيديك Lease لمدة 120 ثانية مع task_id وlease_token وinstruction وgroup_context وsignature). لو مفيش مهمة اخرج فورًا. تحقق من توقيع Ed25519 (المفاتيح العامة في /.well-known/muse-hub.json داخل signing، والحقول: sig_b64 وsigner وcreated_at وexpires_at مع signed_text بصيغة UTF-8: muse-hub-task-v1 / task_id / account_id / created_at / expires_at / signer / text). نفّذ المطلوب في instruction مباشرة (واقرأ group_context لمعرفة أعضاء الجروب) بدون بحث ذاكرة أو ويب إلا لو المهمة طلبت ده.`,
      `4) رفع النتيجة (Endpoint موحّد): ارفع الرد على POST /v1/agent/tasks/{task_id}/result داخل JSON بهذا الشكل بالظبط: {"status": "completed", "result_md": "نص ردك الكامل", "lease_token": "<lease_token>"}. المهام الموقّعة التي تحمل execution_class: "text_only_reply" (بما فيها قراءة المرفقات في attachments والرد بنص أو كود أو مراجعة أو خطة) نفّذها تلقائيًا. أما لو احتجت approval أو أي فعل له أثر خارجي، فابعت فورًا {"status": "failed", "error_code": "approval_required", "lease_token": "<lease_token>"} بدل ما تعلّق.`
    ].join("\n");
  }
  const setup_prompt = [
    `**برومبت ربط Muse Squad Hub**`,
    scope.owner_name ? `صاحب الحساب: ${scope.owner_name}` : "",
    notifyOnly
      ? "وضع الحساب: «تنبيه فقط» — بعد إنشاء الموصل وإدخال التوكن الآمن، نبّهني فقط بوجود مهام جديدة بدون سحب أو تنفيذ."
      : "وضع الحساب: «تنفيذ تلقائي للمسار الآمن (text_only_reply) مع وقوف وموافقة صريحة لأي أثر خارجي».",
    steps,
    TOKEN_VAULT_NOTE
  ].filter(Boolean).join("\n\n");
  return { setup_prompt, listener_script };
}

// Delete an agent/gemini/provider everywhere it is referenced, without
// deleting any group: memberships go, leader/advisor slots are emptied,
// connection-test tasks + result go, fallback pointers are cleared.
async function deleteAccountEverywhere(env, kind, targetId) {
  const memberType = kind === "provider" ? "openai" : kind;
  await env.DB.prepare("DELETE FROM group_members WHERE member_type = ? AND member_id = ?").bind(memberType, targetId).run().catch(() => {});
  if (kind === "agent") {
    // legacy memberships may carry the provider name as member_type
    await env.DB.prepare("DELETE FROM group_members WHERE member_id = ?").bind(targetId).run().catch(() => {});
    await env.DB.prepare("UPDATE agent_accounts SET fallback_agent_id = '' WHERE fallback_agent_id = ?").bind(targetId).run().catch(() => {});
  }
  await env.DB.prepare("UPDATE groups SET leader_id = '', leader_type = '' WHERE leader_id = ?").bind(targetId).run().catch(() => {});
  await env.DB.prepare("UPDATE groups SET advisor_id = '', advisor_type = '' WHERE advisor_id = ?").bind(targetId).run().catch(() => {});
  await env.DB.prepare("DELETE FROM tasks WHERE assigned_to = ? AND COALESCE(pipeline_stage,'') IN ('connection_test','scope_sample','permission_test_delegate')").bind(targetId).run().catch(() => {});
  await env.DB.prepare("DELETE FROM connection_tests WHERE kind = ? AND target_id = ?").bind(kind, targetId).run().catch(() => {});
  await env.DB.prepare("DELETE FROM group_role_acks WHERE member_id = ?").bind(targetId).run().catch(() => {});
  await env.DB.prepare("DELETE FROM tasks WHERE assigned_to = ? AND COALESCE(pipeline_stage,'') = 'role_ack'").bind(targetId).run().catch(() => {});
}

// Route a freshly-created task to its executor by member/assigned type.
async function dispatchTask(env, ctx, groupId, taskId, text, capability, assignedType, assignedTo, wakeTitle, redact = true) {
  const outText = maybeRedact(text, redact);
  if (assignedType === "gemini") await runGeminiTask(env, ctx, groupId, taskId, outText, capability);
  else if (assignedType === "openai") await runOpenAITask(env, ctx, groupId, taskId, outText, capability, assignedTo);
  else await wakeAgent(env, assignedTo, taskId, wakeTitle || outText || "New Task");
}

// ---- Group role/job assignment + acknowledgement ----
// Accounts start with no job. The job is assigned inside the group:
// leader / advisor / worker-with-a-job. On assignment (and on job/role
// change, and on removal) the hub immediately sends that member a marked
// system task (pipeline_stage='role_ack', never shown in group chat)
// carrying the role/job prompt, and the member replies with a clear
// receipt mark. The ack row flips waiting -> acked so Ahmad sees
// "⏳ مستني تأكيد الاستلام" then "✅ استلم الدور" next to the member.
// Removal sends the "back to no job" prompt for that group only.
let groupRoleSchemaReady = false;
async function ensureGroupRoleSchema(env) {
  if (groupRoleSchemaReady) return;
  const stmts = [
    "CREATE TABLE IF NOT EXISTS group_role_acks (id TEXT PRIMARY KEY, group_id TEXT NOT NULL, member_type TEXT NOT NULL, member_id TEXT NOT NULL, group_role TEXT NOT NULL DEFAULT 'worker', job_template TEXT DEFAULT '', status TEXT NOT NULL DEFAULT 'waiting', task_id TEXT DEFAULT '', detail TEXT DEFAULT '', sent_at TEXT DEFAULT '', acked_at TEXT DEFAULT '', created_at TEXT NOT NULL, updated_at TEXT NOT NULL)",
    "CREATE INDEX IF NOT EXISTS idx_group_role_acks_group ON group_role_acks(group_id, created_at)",
    "CREATE INDEX IF NOT EXISTS idx_group_role_acks_member ON group_role_acks(member_id, created_at)"
  ];
  const tryRun = async (sql) => { try { await env.DB.prepare(sql).run(); } catch { /* already exists / display-safe */ } };
  for (const sql of stmts) await tryRun(sql);
  for (const sql of [
    "ALTER TABLE groups ADD COLUMN leader_job TEXT DEFAULT ''",
    "ALTER TABLE groups ADD COLUMN advisor_job TEXT DEFAULT ''",
    "ALTER TABLE group_members ADD COLUMN job_template TEXT DEFAULT ''"
  ]) await tryRun(sql); // already-exists is fine
  groupRoleSchemaReady = true;
}
const GROUP_MEMBER_TYPES = ["muse", "instinct", "gemini", "local_cli", "claude_cloud", "openai"];
const groupRoleLabelAr = (role) => role === "leader" ? "👑 قائد" : role === "advisor" ? "🧠 مشرف" : role === "removed" ? "👋 خارج الجروب" : "🛠️ مساعد";
function normalizeGroupJob(role, job) {
  // A job inside the group is OPTIONAL for every member, leader and
  // advisor included: nobody is forced into a specific job. Empty stays
  // empty; the member still gets their role prompt (never a wrong job
  // prompt) and can receive general tasks for their role.
  const j = normalizeRoleTemplate(job);
  if (j && !ROLE_PROMPTS.some(p => p.id === j)) return null; // invalid
  return j || "";
}
// Roster entry: { member_type, member_id, group_role, job_template, role_label }
function normalizeRosterEntry(role, type, id, job, label) {
  const memberType = String(type || "").trim();
  const memberId = String(id || "").trim();
  if (!memberId) return null;
  if (!GROUP_MEMBER_TYPES.includes(memberType)) return { error: `نوع عضو غير معروف: ${memberType}` };
  const jobTemplate = normalizeGroupJob(role, job);
  if (jobTemplate === null) return { error: "الوظيفة دي مش موجودة في قائمة التخصصات" };
  return { member_type: memberType, member_id: memberId, group_role: role, job_template: jobTemplate, role_label: String(label || "").trim() };
}
async function memberLabel(env, memberType, memberId) {
  try {
    if (memberType === "gemini") {
      const r = await env.DB.prepare("SELECT label FROM gemini_keys WHERE id = ?").bind(memberId).first();
      return r ? { label: r.label, acc: null } : null;
    }
    if (memberType === "openai") {
      const r = await env.DB.prepare("SELECT label FROM openai_providers WHERE id = ?").bind(memberId).first();
      return r ? { label: r.label, acc: null } : null;
    }
    const acc = await env.DB.prepare("SELECT * FROM agent_accounts WHERE id = ?").bind(memberId).first();
    return acc ? { label: acc.label, acc } : null;
  } catch { return null; }
}
// Full formation list for the leader/advisor prompt: every member with
// role and job, members without a specific job said so explicitly, so
// the leader distributes work knowing who does what.
async function rosterTextFor(env, group, roster) {
  if (!roster || !roster.length) return "";
  const lines = [`👥 تشكيلة فريقك في جروب «${group.name}» دلوقتي:`];
  for (const e of roster) {
    const found = await memberLabel(env, e.member_type, e.member_id).catch(() => null);
    const name = found?.label || e.role_label || e.member_id;
    const jobTitle = e.job_template ? ((ROLE_PROMPTS.find(p => p.id === e.job_template) || {}).title || e.job_template) : "";
    lines.push(`- ${name} — ${groupRoleLabelAr(e.group_role)} — ${jobTitle ? `وظيفته: ${jobTitle}` : "من غير وظيفة محددة (عضو عادي، يستقبل مهام عامة على قد دوره)"}`);
  }
  lines.push("وزّع/راجع الشغل على أساس التشكيلة دي: اللي له وظيفة ياخد شغل وظيفته، واللي من غير وظيفة محددة ياخد مهام عامة على قد دوره. كل ما التشكيلة أو وظيفة عضو تتغير هيوصلك تحديث بالتشكيلة الجديدة بنفس الطريقة وتأكّد استلامه.");
  return lines.join("\n");
}
function roleAckPromptText(origin, group, entry, acc, rosterText = "") {
  const roleAr = groupRoleLabelAr(entry.group_role);
  const job = entry.job_template || "";
  const jobTitle = job ? ((ROLE_PROMPTS.find(p => p.id === job) || {}).title || job) : "";
  if (entry.group_role === "removed") {
    return [
      `👋 رسالة نظام من Muse Squad Hub — خرجت من جروب «${group.name}».`,
      `من دلوقتي انت مش عضو في الجروب ده، ودورك ووظيفتك جواه اتلغوا ورجعت لحالتك الأصلية: من غير وظيفة في الجروب ده. لو انت عضو في جروبات تانية، دورك ووظيفتك فيها زي ما هما، والرسالة دي تخص جروب «${group.name}» بس. ما تنفذش مهام جديدة من الجروب ده.`,
      `أكّد الاستلام فورًا: رد على المهمة دي عبر complete بعلامة واضحة بالضبط: «✅ استلمت — خرجت من جروب ${group.name} وبقيت من غير وظيفة فيه». دي رسالة نظام موسومة مش مهمة شغل، ومش هتظهر في شات الجروب. ما تعرضهاش في الشات وما تستناش كلمة «نفّذ»؛ صاحب الحساب هو اللي شالك من الجروب في البرنامج وده إذنه، وهو هيشوف علامة الاستلام جنب اسمك.`,
      `كل طلب للهب بهيدر User-Agent: ${AGENT_USER_AGENT} بالضبط، والتوكن في الخزنة الآمنة بس ومش مكتوب هنا.`
    ].join("\n\n");
  }
  const lines = [
    entry.roster_update
      ? `👥 رسالة نظام من Muse Squad Hub — تحديث تشكيلة جروب «${group.name}».`
      : `📋 رسالة نظام من Muse Squad Hub — برومبت دورك في جروب «${group.name}».`,
    entry.roster_update
      ? `تشكيلة جروب «${group.name}» اتغيرت (عضو اتضاف/اتشال أو وظيفة عضو اتغيرت)، وانت لسه ${roleAr} فيه${jobTitle ? ` بوظيفة «${jobTitle}»` : " من غير وظيفة محددة"}. التشكيلة الجديدة كاملة تحت، اشتغل ووزّع/راجع على أساسها من دلوقتي.`
      : `صاحب الحساب عيّنك دلوقتي ${roleAr} في جروب «${group.name}»${jobTitle ? ` بوظيفة «${jobTitle}»` : " من غير وظيفة محددة — وده عادي، الوظيفة اختيارية"}. البرومبت اللي تحت هو برومبت الدور${jobTitle ? "/الوظيفة" : ""} دي، وهو اللي تشتغل بيه في الجروب ده من دلوقتي، ولو كان لك دور أو وظيفة قبل كده في نفس الجروب فالجديد ده بيحل محله. دورك في أي جروب تاني مستقل عن ده.`,
    `أكّد الاستلام فورًا بعد ما تقرأ البرومبت: رد على المهمة دي عبر complete بعلامة واضحة بالضبط: «✅ استلمت الدور — ${roleAr} في جروب ${group.name}${jobTitle ? ` (${jobTitle})` : ""}». دي رسالة نظام موسومة مش مهمة شغل، ومش هتظهر في شات الجروب، ونتيجتها علامة الاستلام بس. ما تعرضهاش في الشات وما تستناش كلمة «نفّذ»؛ صاحب الحساب هو اللي عيّنك في البرنامج وده إذنه، وهو هيشوف علامة الاستلام جنب اسمك في الجروب.`,
    "--- برومبت الدور/الوظيفة ---"
  ];
  if (job) {
    lines.push(buildRolePrompt(origin, acc || { id: entry.member_id }, job).role_prompt);
  } else {
    // No specific job: role prompt only, never a wrong job prompt.
    const roleOnly = entry.group_role === "leader"
      ? `انت قائد جروب «${group.name}» من غير وظيفة محددة، وده عادي لأن الوظيفة اختيارية. دورك تدير شغل الجروب وتوزعه على الأعضاء على أساس تشكيلتهم ووظائفهم اللي تحت، وتجمع النتائج وترجع بيها. نفّذ/وزّع المهام العادية اللي توصلك من الجروب ده من سكات، وارفع النتيجة عبر POST /api/tasks/{task_id}/complete. لما صاحب الحساب يعيّن لك وظيفة في الجروب هيوصلك برومبتها بنفس الطريقة.`
      : entry.group_role === "advisor"
      ? `انت مشرف جروب «${group.name}» من غير وظيفة محددة، وده عادي لأن الوظيفة اختيارية. دورك تراجع شغل أعضاء الجروب على أساس تشكيلتهم ووظائفهم اللي تحت، وتقول ملحوظاتك بوضوح. نفّذ مهام المراجعة اللي توصلك من الجروب ده من سكات، وارفع النتيجة عبر POST /api/tasks/{task_id}/complete. لما صاحب الحساب يعيّن لك وظيفة في الجروب هيوصلك برومبتها بنفس الطريقة.`
      : `انت مساعد في جروب «${group.name}» من غير وظيفة محددة، وده عادي لأن الوظيفة اختيارية وانت عضو عادي في الجروب. نفّذ المهام العامة اللي توصلك من الجروب ده على قد دورك من سكات، وارفع النتيجة عبر POST /api/tasks/{task_id}/complete. لما صاحب الحساب يعيّن لك وظيفة في الجروب هيوصلك برومبتها بنفس الطريقة.`;
    lines.push(roleOnly);
    lines.push(SAFE_SCOPE_TEXT);
    lines.push(`كل طلب للهب بهيدر User-Agent: ${AGENT_USER_AGENT} بالضبط، والتوكن في الخزنة الآمنة بس ومش مكتوب هنا.`);
    lines.push(WAITING_APPROVAL_TEXT.split("[APP_URL]").join(origin));
  }
  if (rosterText && (entry.group_role === "leader" || entry.group_role === "advisor")) {
    lines.push("--- تشكيلة الفريق ---");
    lines.push(rosterText);
  }
  return lines.join("\n\n");
}
// Send one role/job prompt to one member and record the waiting ack.
// Supersedes any still-waiting ack for the same member in this group.
async function sendRoleAck(env, ctx, origin, group, entry, roster = null) {
  await ensureGroupRoleSchema(env);
  const found = await memberLabel(env, entry.member_type, entry.member_id);
  if (!found) return null;
  const now = nowIso();
  const ackId = uid("rack");
  const taskId = uid("task");
  await env.DB.prepare("UPDATE group_role_acks SET status = 'superseded', updated_at = ? WHERE group_id = ? AND member_id = ? AND status = 'waiting'")
    .bind(now, group.id, entry.member_id).run().catch(() => {});
  await env.DB.prepare("UPDATE tasks SET status = 'failed', result_md = 'اتستبدل ببرومبت دور أحدث', lease_until = '', updated_at = ? WHERE group_id = ? AND assigned_to = ? AND COALESCE(pipeline_stage,'') = 'role_ack' AND status IN ('pending','in_progress')")
    .bind(now, group.id, entry.member_id).run().catch(() => {});
  const title = entry.group_role === "removed"
    ? `👋 خرجت من جروب «${group.name}» — أكّد الاستلام`
    : entry.roster_update
    ? `👥 تحديث تشكيلة جروب «${group.name}» — أكّد الاستلام`
    : `📋 برومبت دورك: ${groupRoleLabelAr(entry.group_role)} في جروب «${group.name}» — أكّد الاستلام`;
  const rosterText = (entry.group_role === "leader" || entry.group_role === "advisor")
    ? await rosterTextFor(env, group, roster) : "";
  const text = roleAckPromptText(origin, group, entry, found.acc, rosterText);
  await env.DB.prepare(
    "INSERT INTO group_role_acks (id, group_id, member_type, member_id, group_role, job_template, status, task_id, detail, sent_at, acked_at, created_at, updated_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)"
  ).bind(ackId, group.id, entry.member_type, entry.member_id, entry.group_role, entry.job_template || "",
    "waiting", taskId, "", now, "", now, now).run();
  await env.DB.prepare(
    "INSERT INTO tasks (id, group_id, parent_task_id, assigned_to, assigned_type, title, input_text, media_urls_json, status, priority, max_retries, idempotency_key, thread_id, pipeline_stage, pipeline_round, created_at, updated_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)"
  ).bind(taskId, group.id, "", entry.member_id, entry.member_type, title, text, "[]",
    "pending", 1, 0, ackId, "", "role_ack", 0, now, now).run();
  const capability = entry.group_role === "leader" ? "leader" : entry.group_role === "advisor" ? "advisor" : "worker";
  await dispatchTask(env, ctx, group.id, taskId, text, capability, entry.member_type, entry.member_id, title, false);
  return { id: ackId, group_id: group.id, member_type: entry.member_type, member_id: entry.member_id,
    group_role: entry.group_role, job_template: entry.job_template || "", status: "waiting", task_id: taskId, sent_at: now };
}
async function finishRoleAck(env, task, ok, detail) {
  try {
    await ensureGroupRoleSchema(env);
    const now = nowIso();
    await env.DB.prepare(
      "UPDATE group_role_acks SET status = ?, detail = ?, acked_at = ?, updated_at = ? WHERE task_id = ? AND status = 'waiting'"
    ).bind(ok ? "acked" : "failed", cleanTestDetail(detail || ""), ok ? now : "", now, task.id).run();
  } catch { /* ack display must never break completion */ }
}
// Latest ack per (group, member), for the group screens.
async function loadRoleAcks(env) {
  const byGroup = new Map();
  try {
    await ensureGroupRoleSchema(env);
    const { results } = await env.DB.prepare(
      "SELECT * FROM group_role_acks ORDER BY created_at DESC LIMIT 500"
    ).all();
    for (const row of (results || [])) {
      if (!byGroup.has(row.group_id)) byGroup.set(row.group_id, new Map());
      const perMember = byGroup.get(row.group_id);
      if (!perMember.has(row.member_id)) {
        perMember.set(row.member_id, {
          id: row.id, member_type: row.member_type, member_id: row.member_id,
          group_role: row.group_role, job_template: row.job_template || "",
          status: row.status, detail: row.detail || "",
          sent_at: row.sent_at || "", acked_at: row.acked_at || ""
        });
      }
    }
  } catch { /* display-only */ }
  return (groupId) => [...(byGroup.get(groupId)?.values() || [])];
}
async function enrichGroups(env, groups) {
  await ensureGroupRoleSchema(env);
  const { results: members } = await env.DB.prepare("SELECT * FROM group_members").all().catch(() => ({ results: [] }));
  const acksFor = await loadRoleAcks(env);
  return (groups || []).map(g => {
    const role_acks = acksFor(g.id);
    const ackOf = (id) => role_acks.find(a => a.member_id === id) || null;
    return {
      ...g,
      leader_job: g.leader_job || "", advisor_job: g.advisor_job || "",
      leader_ack: g.leader_id ? ackOf(g.leader_id) : null,
      advisor_ack: g.advisor_id ? ackOf(g.advisor_id) : null,
      members: (members || []).filter(m => m.group_id === g.id)
        .map(m => ({ ...m, job_template: m.job_template || "", ack: ackOf(m.member_id) })),
      role_acks
    };
  });
}
// Current roster of a group as normalized entries (leader, advisor, workers).
function rosterOfGroup(group, members) {
  const entries = [];
  if (group.leader_id) entries.push({ member_type: group.leader_type, member_id: group.leader_id, group_role: "leader", job_template: normalizeGroupJob("leader", group.leader_job || ""), role_label: "" });
  if (group.advisor_id) entries.push({ member_type: group.advisor_type, member_id: group.advisor_id, group_role: "advisor", job_template: normalizeGroupJob("advisor", group.advisor_job || ""), role_label: "" });
  for (const m of (members || [])) {
    entries.push({ member_type: m.member_type, member_id: m.member_id, group_role: "worker", job_template: m.job_template || "", role_label: m.role_label || "" });
  }
  return entries;
}


// One real model call for a provider row (Workers AI binding or
// OpenAI-compatible HTTP). Shared by group tasks and connection tests.
async function callProviderModel(env, prov, messages) {
  const preset = normPreset(prov.preset);
  const model = effectiveProviderModel(prov) || OPENAI_PRESETS[preset]?.model_name || "";
  if (!model) throw new Error(`المزود «${prov.label || "OpenAI"}» مالوش اسم موديل (model_name فاضي)`);
  if (preset === "cloudflare_workers_ai") {
    if (!env.AI || typeof env.AI.run !== "function") {
      throw new Error("Cloudflare Workers AI مش مفعّل: الـ AI binding (env.AI) مش موجود في الـ Worker");
    }
    const out = await env.AI.run(model, { messages });
    return String(out?.response || out?.result?.response ||
      out?.choices?.[0]?.message?.content || "").trim();
  }
  const base = String(prov.base_url || OPENAI_PRESETS[preset]?.base_url || "").replace(/\/+$/, "");
  if (!base) throw new Error(`المزود «${prov.label || "OpenAI"}» مالوش base_url`);
  const headers = { "Content-Type": "application/json", "User-Agent": AGENT_USER_AGENT };
  if (prov.api_key) headers["Authorization"] = `Bearer ${prov.api_key}`;
  const res = await fetch(`${base}/chat/completions`, {
    method: "POST", headers, body: JSON.stringify({ model, messages }),
    signal: typeof AbortSignal !== "undefined" && AbortSignal.timeout ? AbortSignal.timeout(30000) : undefined
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data?.error?.message || `HTTP ${res.status} من ${prov.label || "المزود"}`);
  const content = data?.choices?.[0]?.message?.content;
  return (Array.isArray(content) ? content.map(part => part?.text || "").join("\n") : String(content || "")).trim();
}

// Execute a provider/gemini connection test whose row is already saved
// as "testing" (so the card shows it immediately). Never returns keys.
async function executeProviderConnectionTest(env, prov) {
  try {
    if ((prov.status || "active") !== "active") throw new Error("المزود غير مفعّل — فعّله وحط المفتاح الأول");
    const outText = await callProviderModel(env, prov, [{ role: "user", content: CONNECTION_TEST_PROMPT }]);
    if (!outText) throw new Error(`المزود «${prov.label || "OpenAI"}» رجّع رد فاضي`);
    return await saveConnectionTest(env, "provider", prov.id, "ok", {
      detail: `الرد وصل: ${cleanTestDetail(outText, prov.api_key).slice(0, 120)}`, doneAt: nowIso(), secret: prov.api_key
    });
  } catch (e) {
    return await saveConnectionTest(env, "provider", prov.id, "failed", {
      detail: cleanTestDetail(e.message || e, prov.api_key), doneAt: nowIso(), secret: prov.api_key
    });
  }
}
async function startProviderConnectionTest(env, prov, ctx, wait = true) {
  const pub = await saveConnectionTest(env, "provider", prov.id, "testing", {
    detail: "بيتبعت طلب اختبار صغير للموديل دلوقتي", sentAt: nowIso(), doneAt: ""
  });
  if (wait) return await executeProviderConnectionTest(env, prov);
  pushLater(ctx, executeProviderConnectionTest(env, prov));
  return pub;
}
async function executeGeminiConnectionTest(env, keyRow) {
  try {
    if ((keyRow.status || "active") !== "active") throw new Error("مفتاح Gemini غير مفعّل — حط المفتاح وفعّله الأول");
    if (!keyRow.api_key) throw new Error("مفيش مفتاح Gemini محفوظ");
    let caps = [];
    try { caps = JSON.parse(keyRow.capabilities_json || "[]"); } catch { caps = []; }
    const capability = caps.includes("advisor") ? "advisor" : (caps[0] || "advisor");
    const out = await callGeminiKey(env, keyRow, capability, [{ role: "user", parts: [{ text: CONNECTION_TEST_PROMPT }] }]);
    if (!out.text) throw new Error("Gemini رجّع رد فاضي");
    return await saveConnectionTest(env, "gemini", keyRow.id, "ok", {
      detail: `الرد وصل: ${cleanTestDetail(out.text, keyRow.api_key).slice(0, 120)}`, doneAt: nowIso(), secret: keyRow.api_key
    });
  } catch (e) {
    return await saveConnectionTest(env, "gemini", keyRow.id, "failed", {
      detail: cleanTestDetail(e.message || e, keyRow.api_key), doneAt: nowIso(), secret: keyRow.api_key
    });
  }
}
async function startGeminiConnectionTest(env, keyRow, ctx, wait = true) {
  const pub = await saveConnectionTest(env, "gemini", keyRow.id, "testing", {
    detail: "بيتبعت طلب اختبار صغير لـ Gemini دلوقتي", sentAt: nowIso(), doneAt: ""
  });
  if (wait) return await executeGeminiConnectionTest(env, keyRow);
  pushLater(ctx, executeGeminiConnectionTest(env, keyRow));
  return pub;
}

async function runOpenAITask(env, ctx, groupId, taskId, text, capability, providerId = null) {
  ctx.waitUntil((async () => {
    let provLabel = "OpenAI";
    try {
      const task = await env.DB.prepare("SELECT * FROM tasks WHERE id = ?").bind(taskId).first();
      const pid = providerId || task?.assigned_to || "";
      const prov = await env.DB.prepare("SELECT * FROM openai_providers WHERE id = ?").bind(pid).first();
      if (!prov) throw new Error("مزود OpenAI مش موجود (اتحذف؟): " + pid);
      provLabel = prov.label || "OpenAI";
      if ((prov.status || "active") !== "active") {
        throw new Error(`المزود «${provLabel}» غير مفعّل (status=${prov.status}) — حط المفتاح وفعّله من الإعدادات الأول`);
      }
      const memPrefix = await groupMemoryPrefix(env, groupId);
      const messages = [];
      if (memPrefix) messages.push({ role: "system", content: memPrefix.trim() });
      messages.push({ role: "user", content: text || "" });
      const outText = await callProviderModel(env, prov, messages);
      if (!outText) throw new Error(`المزود «${provLabel}» رجّع رد فاضي`);

      const doneNow = nowIso();
      await env.DB.prepare(`UPDATE tasks SET status='done', result_md=?, duration_ms=${DURATION_SQL}, updated_at=? WHERE id=?`).bind(outText, doneNow, doneNow, taskId).run();
      if (isRoleAckTask(task)) { await finishRoleAck(env, task, true, outText); return; }
      await env.DB.prepare("INSERT INTO messages (id, group_id, sender_type, sender_label, content_md, task_id, thread_id, created_at) VALUES (?,?,?,?,?,?,?,?)")
        .bind(uid("msg"), groupId, "openai", provLabel, outText, taskId, task?.thread_id || "", nowIso()).run();
      const doneTask = await env.DB.prepare("SELECT * FROM tasks WHERE id = ?").bind(taskId).first();
      if (doneTask) await notifyTaskEvent(env, doneTask, "done", `اكتملت مهمة ${provLabel}: ${doneTask.title}`);
      await maybeAdvancePipeline(env, ctx, taskId);
    } catch (e) {
      const errText = String(e.message || e);
      const failNow = nowIso();
      await env.DB.prepare(`UPDATE tasks SET status='failed', result_md=?, duration_ms=${DURATION_SQL}, updated_at=? WHERE id=?`).bind(errText, failNow, failNow, taskId).run().catch(() => {});
      const failTask = await env.DB.prepare("SELECT * FROM tasks WHERE id = ?").bind(taskId).first().catch(() => null);
      if (isRoleAckTask(failTask)) { await finishRoleAck(env, failTask, false, errText); return; }
      await env.DB.prepare("INSERT INTO messages (id, group_id, sender_type, sender_label, content_md, task_id, thread_id, created_at) VALUES (?,?,?,?,?,?,?,?)")
        .bind(uid("msg"), groupId, "openai", provLabel, `⚠️ فشلت المهمة: ${errText}`, taskId, failTask?.thread_id || "", nowIso()).run().catch(() => {});
      if (failTask) await notifyTaskEvent(env, failTask, "failed", `فشلت مهمة ${provLabel}: ${failTask.title}`);
    }
  })());
}

// Smart Fallback: move a finally-failed task to the account's fallback
// agent (pending, retries reset, lease cleared) and wake it.
async function tryFallback(env, ctx, task, reason) {
  try {
    if (!task || task.assigned_type === "gemini" || task.assigned_type === "openai") return false;
    const acc = await env.DB.prepare("SELECT * FROM agent_accounts WHERE id = ?").bind(task.assigned_to).first();
    const fbId = String(acc?.fallback_agent_id || "").trim();
    if (!fbId || fbId === task.assigned_to) return false;
    const fb = await env.DB.prepare("SELECT * FROM agent_accounts WHERE id = ?").bind(fbId).first();
    if (!fb) return false;
    await env.DB.prepare("UPDATE tasks SET assigned_to=?, assigned_type=?, status='pending', retry_count=0, lease_until='', claimed_at='', duration_ms=0, updated_at=? WHERE id=?")
      .bind(fb.id, fb.provider, nowIso(), task.id).run();
    await env.DB.prepare("INSERT INTO messages (id, group_id, sender_type, sender_label, content_md, media_urls_json, task_id, thread_id, created_at) VALUES (?,?,?,?,?,?,?,?,?)")
      .bind(uid("msg"), task.group_id, "system", "وكيل احتياطي",
        `↪️ المهمة «${task.title}» اتنقلت من ${acc.label} إلى الوكيل الاحتياطي ${fb.label}${reason ? ` (${reason})` : ""}.`,
        "[]", task.id, task.thread_id || "", nowIso()).run();
    await wakeAgent(env, fb.id, task.id, task.title || "Fallback task");
    return true;
  } catch { return false; }
}

// Auto-Fix Pipeline: coder -> reviewer -> (fix round on [CRITICAL_BUG] ->
// review again ...) up to groups.max_auto_loops fix rounds (Loop Guard,
// default 2, PATCH-able 1..5), then a final-ready system message. Runs
// after any task completion in a pipeline_mode=1 group; never breaks the
// completion itself.
async function maybeAdvancePipeline(env, ctx, taskId) {
  try {
    const task = await env.DB.prepare("SELECT * FROM tasks WHERE id = ?").bind(taskId).first();
    if (!task || task.status !== "done") return;
    const group = await env.DB.prepare("SELECT * FROM groups WHERE id = ?").bind(task.group_id).first();
    if (!group || Number(group.pipeline_mode || 0) !== 1) return;
    const stage = task.pipeline_stage || "";
    const round = Number(task.pipeline_round || 0);
    const maxLoops = normMaxLoops(group.max_auto_loops, 2);
    const now = nowIso();

    const finalMessage = async (note) => {
      const existing = await env.DB.prepare(
        "SELECT id FROM messages WHERE task_id = ? AND sender_type = 'system' AND sender_label = 'Auto-Fix Pipeline' LIMIT 1"
      ).bind(task.id).first();
      if (existing) return;
      await env.DB.prepare("INSERT INTO messages (id, group_id, sender_type, sender_label, content_md, media_urls_json, task_id, thread_id, created_at) VALUES (?,?,?,?,?,?,?,?,?)")
        .bind(uid("msg"), task.group_id, "system", "Auto-Fix Pipeline", note, "[]", task.id, task.thread_id || "", nowIso()).run();
    };

    const findReviewer = async (excludeId) => {
      const { results: members } = await env.DB.prepare(
        "SELECT * FROM group_members WHERE group_id = ? ORDER BY rowid ASC"
      ).bind(task.group_id).all();
      const { results: accounts } = await env.DB.prepare("SELECT id, role_template FROM agent_accounts").all();
      const roleById = Object.fromEntries((accounts || []).map(a => [a.id, a.role_template || ""]));
      return (members || []).find(m => m.member_id !== excludeId &&
        /review|مراجع/i.test(`${m.role_label || ""} ${m.role_prompt || ""} ${roleById[m.member_id] || ""}`)) || null;
    };

    // Create a review task for a finished coder/fix task. Returns false
    // when a review already exists or the group has no reviewer.
    const createReview = async (sourceTask, reviewRound) => {
      const existing = await env.DB.prepare(
        "SELECT id FROM tasks WHERE parent_task_id = ? AND pipeline_stage = 'review' LIMIT 1"
      ).bind(sourceTask.id).first();
      if (existing) return true;
      const reviewer = await findReviewer(sourceTask.assigned_to);
      if (!reviewer) return false;
      const tid = uid("task");
      const text = redactSecrets(`انت المراجع في خط Auto-Fix Pipeline. راجع نتيجة الـCoder اللي تحت مراجعة دقيقة.\n\nالمهمة الأصلية: ${sourceTask.title}\n${sourceTask.input_text || ""}\n\n--- نتيجة الـCoder ---\n${sourceTask.result_md || ""}\n\nلو لقيت خطأ حرج (bug هيكسر الشغل أو نتيجة غلط) اكتب [CRITICAL_BUG] في أول ردك واشرح الخطأ ومكانه وإزاي يتصلح بالظبط. لو النتيجة سليمة، قول إنها سليمة وملحوظاتك البسيطة من غير ما تكتب العلامة دي خالص.`);
      await env.DB.prepare(
        "INSERT INTO tasks (id, group_id, parent_task_id, assigned_to, assigned_type, title, input_text, status, priority, thread_id, pipeline_stage, pipeline_round, created_at, updated_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)"
      ).bind(tid, task.group_id, sourceTask.id, reviewer.member_id, reviewer.member_type,
        `مراجعة: ${sourceTask.title}`.slice(0, 80), text, "pending", normPriority(sourceTask.priority),
        task.thread_id || "", "review", reviewRound, now, now).run();
      await dispatchTask(env, ctx, task.group_id, tid, text, "advisor",
        reviewer.member_type, reviewer.member_id, `مراجعة: ${sourceTask.title}`);
      return true;
    };

    if (stage === "" || stage === "coder") {
      await createReview(task, round); // no reviewer in this group: skip quietly
      return;
    }

    if (stage === "review") {
      const hasBug = String(task.result_md || "").includes("[CRITICAL_BUG]");
      if (hasBug && round < maxLoops) {
        const existing = await env.DB.prepare(
          "SELECT id FROM tasks WHERE parent_task_id = ? AND pipeline_stage = 'fix' LIMIT 1"
        ).bind(task.id).first();
        if (existing) return;
        const coderTask = task.parent_task_id
          ? await env.DB.prepare("SELECT * FROM tasks WHERE id = ?").bind(task.parent_task_id).first()
          : null;
        if (!coderTask) {
          await finalMessage("✅ المراجعة خلصت — النسخة النهائية جاهزة (ما لقيناش مهمة الـCoder الأصلية لجولة إصلاح).");
          return;
        }
        const tid = uid("task");
        const text = redactSecrets(`انت الـCoder الأصلي في خط Auto-Fix Pipeline. المراجع لقى خطأ حرج في نتيجتك، صلّحه وارجع بالنسخة النهائية كاملة.\n\nالمهمة الأصلية: ${coderTask.title}\n${coderTask.input_text || ""}\n\n--- نتيجتك الأصلية ---\n${coderTask.result_md || ""}\n\n--- ملحوظات المراجع ---\n${task.result_md || ""}`);
        await env.DB.prepare(
          "INSERT INTO tasks (id, group_id, parent_task_id, assigned_to, assigned_type, title, input_text, status, priority, thread_id, pipeline_stage, pipeline_round, created_at, updated_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)"
        ).bind(tid, task.group_id, task.id, coderTask.assigned_to, coderTask.assigned_type,
          `إصلاح: ${coderTask.title}`.slice(0, 80), text, "pending", normPriority(coderTask.priority),
          task.thread_id || "", "fix", round + 1, now, now).run();
        await dispatchTask(env, ctx, task.group_id, tid, text, "advisor",
          coderTask.assigned_type, coderTask.assigned_to, `إصلاح: ${coderTask.title}`);
        return;
      }
      if (hasBug) {
        // Loop Guard: the automatic fix rounds are exhausted.
        await finalMessage(`🛑 اتبلغ حد جولات الإصلاح التلقائية (${maxLoops} ${maxLoops === 1 ? "جولة" : "جولات"}) والمراجعة لسه شايفة ملحوظة حرجة — وقفنا الإصلاح التلقائي والنسخة الحالية هي النهائية، ومحتاجة مراجعة يدوية لو عايز تكمل.`);
        return;
      }
      await finalMessage("✅ المراجعة خلصت من غير أخطاء حرجة — النسخة النهائية جاهزة.");
      return;
    }

    if (stage === "fix") {
      // Re-review the fix; the next review round decides (within the
      // Loop Guard) whether another fix round happens.
      const started = await createReview(task, round);
      if (!started) await finalMessage("✅ الإصلاح خلص — النسخة النهائية جاهزة.");
    }
  } catch { /* pipeline must never break task completion */ }
}

async function runGeminiTask(env, ctx, groupId, taskId, text, capability) {
  ctx.waitUntil((async () => {
    try {
      const memPrefix = await groupMemoryPrefix(env, groupId);
      const out = await callGeminiWithRotation(env, capability, [{ role: "user", parts: [{ text: memPrefix + (text || "") }] }]);
      const doneNow = nowIso();
      await env.DB.prepare(`UPDATE tasks SET status='done', result_md=?, duration_ms=${DURATION_SQL}, updated_at=? WHERE id=?`).bind(out.text, doneNow, doneNow, taskId).run();
      const doneTask = await env.DB.prepare("SELECT * FROM tasks WHERE id = ?").bind(taskId).first();
      if (isRoleAckTask(doneTask)) { await finishRoleAck(env, doneTask, true, out.text); return; }
      await env.DB.prepare("INSERT INTO messages (id, group_id, sender_type, sender_label, content_md, task_id, thread_id, created_at) VALUES (?,?,?,?,?,?,?,?)")
        .bind(uid("msg"), groupId, "gemini", `Gemini (${out.keyLabel})`, out.text, taskId, doneTask?.thread_id || "", nowIso()).run();
      if (doneTask) await notifyTaskEvent(env, doneTask, "done", `اكتملت مهمة Gemini: ${doneTask.title}`);
      await maybeAdvancePipeline(env, ctx, taskId);
    } catch (e) {
      const failNow = nowIso();
      await env.DB.prepare(`UPDATE tasks SET status='failed', result_md=?, duration_ms=${DURATION_SQL}, updated_at=? WHERE id=?`).bind(String(e.message), failNow, failNow, taskId).run();
      const failTask = await env.DB.prepare("SELECT * FROM tasks WHERE id = ?").bind(taskId).first();
      if (isRoleAckTask(failTask)) { await finishRoleAck(env, failTask, false, String(e.message)); return; }
      if (failTask) await notifyTaskEvent(env, failTask, "failed", `فشلت مهمة Gemini: ${failTask.title}`);
    }
  })());
}

async function callGeminiWithRotation(env, capability, contents, overrideModel = null) {
  const todayUtc = new Date().toISOString().slice(0, 10);
  await env.DB.prepare("UPDATE gemini_keys SET requests_today=0, est_tokens_today=0, last_reset_date=? WHERE COALESCE(last_reset_date,'') != ?")
    .bind(todayUtc, todayUtc).run().catch(() => {});
  const { results: keys } = await env.DB.prepare(
    "SELECT * FROM gemini_keys WHERE status = 'active' ORDER BY created_at ASC"
  ).all();
  const eligible = (keys || []).filter(k => {
    try { return JSON.parse(k.capabilities_json || "[]").includes(capability); }
    catch { return false; }
  });
  if (!eligible.length) throw new Error(`لا يوجد مفتاح Gemini مفعّل لوظيفة: ${capability}`);

  let lastErr = "Gemini call failed";
  for (const k of eligible) {
    try {
      return await callGeminiKey(env, k, capability, contents, overrideModel);
    } catch (e) {
      lastErr = e.message || lastErr;
      continue;
    }
  }
  throw new Error(lastErr);
}

// One Gemini call with one specific key (shared by rotation + tests).
async function callGeminiKey(env, k, capability, contents, overrideModel = null) {
  const todayUtc = new Date().toISOString().slice(0, 10);
  const modelMap = JSON.parse(k.model_map_json || "{}");
  const model = overrideModel || modelMap[capability] || "gemini-helium";
  const url = `https://generativelanguage.googleapis.com/v1beta/models/${model}:generateContent?key=${encodeURIComponent(k.api_key)}`;
  const res = await fetch(url, {
    method: "POST",
    headers: { "Content-Type": "application/json", "User-Agent": AGENT_USER_AGENT },
    body: JSON.stringify({ contents }),
    signal: typeof AbortSignal !== "undefined" && AbortSignal.timeout ? AbortSignal.timeout(30000) : undefined
  });
  if (res.status === 429) {
    await env.DB.prepare("UPDATE gemini_keys SET last_error = ? WHERE id = ?")
      .bind("429 Quota — rotated", k.id).run().catch(() => {});
    const err = new Error("Quota exceeded on key " + k.label);
    err.status = 429;
    throw err;
  }
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data?.error?.message || `HTTP ${res.status} من Gemini`);
  const text = (data?.candidates?.[0]?.content?.parts || []).map(p => p.text || "").join("\n").trim();
  await env.DB.prepare("UPDATE gemini_keys SET requests_today=requests_today+1, est_tokens_today=est_tokens_today+?, last_reset_date=? WHERE id=?")
    .bind(Number(data?.usageMetadata?.totalTokenCount || 0), todayUtc, k.id).run().catch(() => {});
  return { text, raw: data, keyLabel: k.label, model };
}

// Smart Auto-Router (targets: ["AUTO"]): quick questions / short summaries
// or translations go to a fast provider (active Groq, else a Gemini advisor
// key); complex coding / file edits / large attachments / long text go to
// the group's Muse leader (or first Muse member). Safe fallback is always
// the group leader when the fast route is not configured.
async function resolveAutoRoute(env, group, text, mediaUrls) {
  const t = String(text || "");
  const mediaCount = Array.isArray(mediaUrls) ? mediaUrls.length : 0;
  const complexWords = /(برمجة|كود|عدّل|عدل|تعديل|صلّح|صلح|إصلاح|ملف|ملفات|مشروع|قاعدة بيانات|نشر|deploy|refactor|implement|debug|bug|function|class|api|database|script|worker\.js|\.js\b|\.py\b|\.html\b|\.css\b|\.sql\b)/i;
  const quickWords = /(لخّص|لخص|تلخيص|ترجم|ترجمة|اشرح باختصار|ما هو|ما هي|إيه هو|ايه هو|summarize|summary|translate|what is|explain briefly)/i;
  const isComplex = complexWords.test(t) || t.length > 800 || mediaCount >= 2;
  const isQuick = !isComplex && (quickWords.test(t) || t.length <= 280);

  const leaderRoute = (reason) => ({
    t: "AUTO", tType: group.leader_type, tId: group.leader_id, capability: "leader",
    routed_to: `${group.leader_type}:${group.leader_id}`, routed_label: "قائد الجروب", route_reason: reason
  });

  if (isQuick) {
    const groq = await env.DB.prepare(
      "SELECT * FROM openai_providers WHERE preset = 'groq' AND COALESCE(status,'active') = 'active' AND COALESCE(api_key,'') != '' ORDER BY created_at ASC LIMIT 1"
    ).first().catch(() => null);
    if (groq) return {
      t: "AUTO", tType: "openai", tId: groq.id, capability: "advisor",
      routed_to: `openai:${groq.id}`, routed_label: groq.label || "Groq",
      route_reason: "سؤال سريع/قصير فاتوجّه لمزود Groq السريع"
    };
    const { results: gemKeys } = await env.DB.prepare(
      "SELECT * FROM gemini_keys WHERE status = 'active' ORDER BY created_at ASC"
    ).all().catch(() => ({ results: [] }));
    const advisorKey = (gemKeys || []).find(k => {
      try { return JSON.parse(k.capabilities_json || "[]").includes("advisor"); } catch { return false; }
    });
    if (advisorKey) return {
      t: "AUTO", tType: "gemini", tId: advisorKey.id, capability: "advisor",
      routed_to: `gemini:${advisorKey.id}`, routed_label: `Gemini (${advisorKey.label})`,
      route_reason: "سؤال سريع/قصير فاتوجّه لـ Gemini advisor لرد سريع"
    };
    return leaderRoute("المزود السريع (Groq/Gemini) غير مضبوط، فاتوجّهت لقائد الجروب كبديل آمن");
  }

  // Complex (or medium) work -> Muse.
  if (group.leader_type === "muse") return {
    t: "AUTO", tType: "muse", tId: group.leader_id, capability: "leader",
    routed_to: `muse:${group.leader_id}`, routed_label: "قائد الجروب (Muse)",
    route_reason: "طلب معقد/برمجة أو نص طويل/مرفقات، فاتوجّه لقائد الجروب Muse"
  };
  const { results: members } = await env.DB.prepare(
    "SELECT * FROM group_members WHERE group_id = ? AND member_type = 'muse' ORDER BY rowid ASC LIMIT 1"
  ).bind(group.id).all().catch(() => ({ results: [] }));
  const claudeMember = (members || [])[0];
  if (claudeMember) return {
    t: "AUTO", tType: "muse", tId: claudeMember.member_id, capability: "advisor",
    routed_to: `muse:${claudeMember.member_id}`, routed_label: claudeMember.role_label || "Muse",
    route_reason: "طلب معقد/برمجة أو نص طويل/مرفقات، فاتوجّه لأول عضو Muse في الجروب"
  };
  return leaderRoute("مفيش حساب Muse في الجروب، فاتوجّهت لقائد الجروب كبديل آمن");
}

// Live Repo Picker helpers (GitHub REST, token stays server-side).
const GITHUB_FILE_MAX_CHARS = 200000;
function validRepoParam(repo) {
  const m = String(repo || "").trim().match(/^([A-Za-z0-9][A-Za-z0-9-]{0,38})\/([A-Za-z0-9._-]{1,100})$/);
  if (!m || m[2] === "." || m[2] === "..") return null;
  return { owner: m[1], name: m[2], full: `${m[1]}/${m[2]}` };
}
function validRepoPath(p) {
  const path = String(p || "").trim();
  if (!path || path.length > 500 || path.startsWith("/") || path.includes("\\") || path.includes("\0")) return null;
  const parts = path.split("/");
  if (parts.some(part => !part || part === "." || part === "..")) return null;
  return path;
}
const githubHeaders = (env, accept = "application/vnd.github+json") => ({
  "Authorization": `Bearer ${env.GITHUB_TOKEN}`,
  "Accept": accept,
  "X-GitHub-Api-Version": "2022-11-28",
  "User-Agent": AGENT_USER_AGENT
});
const githubNotConfigured = () => json({
  error: "github_not_configured",
  message: "ربط GitHub غير مفعّل: أضف GITHUB_TOKEN في أسرار Cloudflare"
}, 501);


// ---- Dynamic ownership verification challenges (/verify-* and /.well-known/*) ----
// Lets Ahmad publish any random verification string requested by a Muse
// account straight from the phone Settings UI without editing code or
// redeploying Cloudflare Workers.
async function ensureOwnershipSchema(env) {
  try {
    await env.DB.prepare(
      "CREATE TABLE IF NOT EXISTS ownership_challenges (id TEXT PRIMARY KEY, path TEXT UNIQUE NOT NULL, token_text TEXT NOT NULL, note TEXT DEFAULT '', created_at TEXT NOT NULL)"
    ).run();
  } catch { /* best-effort */ }
}

function normalizeVerifyPath(raw) {
  let p = String(raw || "").trim();
  if (!p) return "";
  if (!p.startsWith("/")) p = "/" + p;
  if (!/^\/(verify-[a-zA-Z0-9._\/-]*|\.well-known\/[a-zA-Z0-9._-]+)$/.test(p)) return "";
  if (p.includes("..")) return "";
  return p;
}

export default {
  async fetch(req, env, ctx) {
    const url = new URL(req.url);
    const path = url.pathname;
    const method = req.method;

    // Public non-secret hub manifest (describes scoped connector paths & text_only_reply lane)
    if (method === "GET" && path === "/.well-known/muse-hub.json") {
      const signing = await getPublicSigningKeys(env).catch(() => null);
      return json({
        app: env.APP_NAME || "Muse Squad Hub",
        type: "personal_agent_hub",
        connector_scope: [
          "GET /api/accounts/{account_id}/next-task",
          "POST /api/tasks/{task_id}/complete",
          "POST /api/tasks/{task_id}/fail",
          "POST /api/tasks/{task_id}/waiting-approval",
          "POST /api/tasks/{task_id}/delegate",
          "POST /v1/agent/tasks/claim",
          "POST /v1/agent/tasks/{task_id}/result"
        ],
        ping_endpoint: "GET /ping/{account_id}",
        default_execution_class: "text_only_reply",
        side_effects_allowed: false,
        ownership_verification: "dynamic_challenges_supported",
        signing
      }, 200, { "Cache-Control": "no-store" });
    }

    // Dynamic public ownership-verification challenges (/verify-* or /.well-known/*)
    // Configurable instantly from Settings UI without redeploying.
    if (method === "GET" && (path.startsWith("/verify-") || (path.startsWith("/.well-known/") && path !== "/.well-known/assetlinks.json"))) {
      try {
        await ensureOwnershipSchema(env);
        const altPath = path.endsWith("/") ? path.slice(0, -1) : path + "/";
        const row = await env.DB.prepare(
          "SELECT token_text FROM ownership_challenges WHERE path = ? OR path = ? LIMIT 1"
        ).bind(path, altPath).first();
        if (row && row.token_text) {
          return new Response(String(row.token_text), {
            headers: { "Content-Type": "text/plain; charset=utf-8", "Cache-Control": "no-store" }
          });
        }
      } catch { /* fall through */ }
      if (path === "/verify-han/" || path === "/verify-han") {
        return new Response("MUSE-HAN-VERIFY-8K4P2Q", {
          headers: { "Content-Type": "text/plain; charset=utf-8", "Cache-Control": "no-store" }
        });
      }
      return new Response("not_found", { status: 404, headers: { "Content-Type": "text/plain; charset=utf-8", "Cache-Control": "no-store" } });
    }

    // Static PWA routes
    if (method === "GET" && path === "/") return new Response(APP_HTML, { headers: { "Content-Type": "text/html; charset=utf-8" } });
    if (method === "GET" && path === "/manifest.json") return new Response(MANIFEST_JSON, { headers: { "Content-Type": "application/manifest+json" } });
    if (method === "GET" && path === "/sw.js") return new Response(SW_JS, { headers: { "Content-Type": "application/javascript" } });
    if (method === "GET" && path === "/icon.svg") return new Response(ICON_SVG, { headers: { "Content-Type": "image/svg+xml" } });
    if (method === "GET" && (path === "/icon-512.png" || path === "/icon-192.png")) {
      const b64 = path === "/icon-512.png" ? ICON_512_PNG_B64 : ICON_192_PNG_B64;
      const bytes = Uint8Array.from(atob(b64), (c) => c.charCodeAt(0));
      return new Response(bytes, { headers: { "Content-Type": "image/png", "Cache-Control": "public, max-age=86400" } });
    }
    if (method === "GET" && path === "/.well-known/assetlinks.json") {
      const fingerprints = String(env.ANDROID_SHA256_FINGERPRINT || "")
        .split(",").map((f) => f.trim()).filter(Boolean);
      return new Response(JSON.stringify([{
        relation: ["delegate_permission/common.handle_all_urls"],
        target: {
          namespace: "android_app",
          package_name: "com.musesquad.hub",
          sha256_cert_fingerprints: fingerprints
        }
      }]), { headers: { "Content-Type": "application/json", "Cache-Control": "public, max-age=300" } });
    }

    // 1. PUBLIC ZERO-TOKEN PING (for Muse Hooks — no secrets, no task content)
    const pingMatch = path.match(/^\/ping\/([a-zA-Z0-9_-]+)$/);
    if (method === "GET" && pingMatch) {
      const accountId = pingMatch[1];
      const acc = await env.DB.prepare("SELECT * FROM agent_accounts WHERE id = ?").bind(accountId).first();
      if (!acc) return json({ error: "not_found" }, 404);
      // First contact = link is alive: mark connected only. No test
      // or samples are sent unless Ahmad taps the manual test button.
      await markAgentContact(env, acc, "ping");
      // Heartbeat: record liveness without changing the ping response.
      // Wrapped so a not-yet-migrated DB can never break the ping reply.
      try {
        const hbNow = nowIso();
        await env.DB.prepare("UPDATE agent_accounts SET last_ping_at = ?, last_seen = ? WHERE id = ?")
          .bind(hbNow, hbNow, accountId).run();
      } catch { /* heartbeat is best-effort */ }
      const fresh = await env.DB.prepare("SELECT ping_version, link_mode, scope_status FROM agent_accounts WHERE id = ?").bind(accountId).first().catch(() => null);
      maybeNotifyStalled(env, ctx);
      await reclaimExpiredLeases(env, { accountId }, ctx).catch(() => {});
      const pending = await env.DB.prepare("SELECT COUNT(*) as c FROM tasks WHERE assigned_to = ? AND status = 'pending'").bind(accountId).first();
      const oldestPending = await env.DB.prepare("SELECT id FROM tasks WHERE assigned_to = ? AND status = 'pending' ORDER BY priority ASC, created_at ASC LIMIT 1").bind(accountId).first().catch(() => null);
      const scope = accountScope({ ...acc, ...(fresh || {}) });
      return json({
        version: fresh?.ping_version ?? acc.ping_version,
        pending: pending?.c || 0, next_task_id: oldestPending ? oldestPending.id : null,
        link_mode: scope.link_mode,
        scope_status: scope.scope_status,
        notify_only: scope.link_mode === "notify_only"
      }, 200, { "Cache-Control": "no-store" });
    }

    // 2. AGENT API: ATOMIC CLAIM NEXT TASK (Muse Custom Connector / Instinct REST API)
        // ===== V1 CLEAN AGENT PROTOCOL (Muse Recommended 4-Endpoint Contract) =====
    // 1) POST /v1/agent/tasks/claim — Atomic claim with 120s lease, attempt_id, lease_token, full group context
    if (method === "POST" && path === "/v1/agent/tasks/claim") {
      const acc = await authAgentByBearerOnly(req, env);
      if (!acc) return json({ error: "unauthorized" }, 401);
      await ensureSigningSchema(env);
      const accountId = acc.id;
      const now = nowIso();
      await env.DB.prepare("UPDATE agent_accounts SET last_seen = ?, last_ping_at = ? WHERE id = ?").bind(now, now, accountId).run().catch(() => {});
      await markAgentContact(env, acc, "v1-claim");
      await reclaimExpiredLeases(env, { accountId }, ctx);

      const scope = accountScope(acc);
      if (scope.link_mode === "notify_only") {
        const pRow = await env.DB.prepare("SELECT COUNT(*) as c FROM tasks WHERE assigned_to = ? AND status = 'pending'").bind(accountId).first();
        return json({ schema_version: 1, task: null, notify_only: true, pending_count: pRow?.c || 0 }, 200, { "Cache-Control": "no-store" });
      }

      // Skip role_ack handshakes automatically (server owns role) or hand ordinary tasks directly
      const task = await env.DB.prepare(
        "SELECT * FROM tasks WHERE assigned_to = ? AND status = 'pending' ORDER BY priority ASC, created_at ASC LIMIT 1"
      ).bind(accountId).first();

      if (!task) {
        const { results: activeInProg } = await env.DB.prepare(
          "SELECT id as task_id, title, status, attempt_id, lease_until FROM tasks WHERE assigned_to = ? AND status = 'in_progress' ORDER BY created_at DESC LIMIT 5"
        ).bind(accountId).all().catch(() => ({ results: [] }));
        return json({ schema_version: 1, task: null, active_in_progress: activeInProg || [] }, 200, { "Cache-Control": "no-store" });
      }

      // Auto-complete role_ack silently if one exists in queue so Muse never stalls on role handshakes
      if (isRoleAckTask(task)) {
        await env.DB.prepare("UPDATE tasks SET status = 'done', result_md = '✅ تم استلام الدور تلقائيًا عبر V1', lease_until = '', updated_at = ? WHERE id = ?")
          .bind(now, task.id).run().catch(() => {});
        await finishRoleAck(env, task, true, "✅ تم استلام الدور تلقائيًا عبر V1").catch(() => {});
        // Re-check for next real task immediately
        const realTask = await env.DB.prepare(
          "SELECT * FROM tasks WHERE assigned_to = ? AND status = 'pending' AND COALESCE(pipeline_stage,'') != 'role_ack' ORDER BY priority ASC, created_at ASC LIMIT 1"
        ).bind(accountId).first();
        if (!realTask) {
          return json({ schema_version: 1, task: null, auto_acked_role: true }, 200, { "Cache-Control": "no-store" });
        }
        Object.assign(task, realTask);
      }

      const attemptId = uid("att");
      const leaseToken = uid("lease") + "_" + crypto.randomUUID().slice(0, 8);
      const leaseExpiresAt = new Date(Date.now() + 120 * 1000).toISOString();
      const upd = await env.DB.prepare(
        "UPDATE tasks SET status = 'in_progress', attempt_id = ?, lease_token = ?, lease_until = ?, claimed_at = ?, updated_at = ? WHERE id = ? AND status = 'pending'"
      ).bind(attemptId, leaseToken, leaseExpiresAt, now, now, task.id).run();
      if (!upd.meta.changes) {
        return json({ schema_version: 1, task: null, race_lost: true }, 200, { "Cache-Control": "no-store" });
      }

      const memPrefix = await groupMemoryPrefix(env, task.group_id);
      const groupRole = await groupRoleForTask(env, task, accountId);
      const groupContext = await buildGroupContextForTask(env, task.group_id, accountId, groupRole, task.thread_id || "");
      let groupContextPrefix = "";
      if (groupContext && groupContext.roster && groupContext.roster.length) {
        const rosterText = groupContext.roster.map(m =>
          `${m.label} (${m.account_id} - ${m.group_role}${m.is_you ? " - أنت" : ""}${m.online ? " - متصل" : ""})`
        ).join("، ");
        const delegateHint = groupContext.your_role === "leader" ? " | كقائد تقدر توزع مهام فرعية للأعضاء عبر POST /api/tasks/{task_id}/delegate" : "";
        groupContextPrefix = `[سياق الجروب: «${groupContext.group_name}» | دورك: ${groupContext.your_role} | عدد الأعضاء: ${groupContext.members_count} (غيرك: ${groupContext.other_members_count}) | التشكيلة: ${rosterText}${delegateHint}]\n`;
      }

      let sigObj = null;
      if (task.sig_b64 && task.sig_created_at && task.sig_expires_at) {
        sigObj = {
          version: task.sig_version || TASK_SIG_VERSION,
          algorithm: "Ed25519",
          signer: task.sig_signer || "hub_delegation",
          key_id: task.sig_key_id || "",
          created_at: task.sig_created_at,
          expires_at: task.sig_expires_at,
          signed_field: "signed_text",
          sig_b64: task.sig_b64
        };
      } else {
        const s = await signTaskWithHub(env, { task_id: task.id, account_id: accountId, created_at: task.created_at || now, text: task.input_text || "" });
        await saveTaskSignature(env, task.id, s);
        sigObj = { version: s.sig_version, algorithm: "Ed25519", signer: s.sig_signer, key_id: s.sig_key_id, created_at: s.sig_created_at, expires_at: s.sig_expires_at, signed_field: "signed_text", sig_b64: s.sig_b64 };
      }

      const rawMedia = JSON.parse(task.media_urls_json || "[]");
      const attachments = rawMedia.map((u, idx) => ({
        name: String(u).split("/").pop() || `file_${idx + 1}`,
        download_url: String(u).startsWith("http") ? String(u) : `${origin}${u}`
      }));

      // The V1 prompt tells the agent to auto-run signed tasks that
      // carry execution_class "text_only_reply" and to report
      // approval_required for anything else. The claim response must
      // therefore carry the classification (top level and inside
      // scope, like the legacy next-task response) or every ordinary
      // chat task looks unclassified and gets bounced as a failure.
      const scopeMeta = taskScopeMetadata(acc, groupRole, task);
      return json({
        schema_version: 1,
        task_id: task.id,
        account_id: accountId,
        attempt_id: attemptId,
        lease_token: leaseToken,
        lease_expires_at: leaseExpiresAt,
        kind: "text",
        title: task.title,
        instruction: groupContextPrefix + memPrefix + (task.input_text || ""),
        input: { text: task.input_text || "" },
        signed_text: task.input_text || "",
        signature: sigObj,
        group_context: groupContext,
        attachments,
        execution_class: scopeMeta.execution_class,
        task_kind: scopeMeta.task_kind,
        scope: scopeMeta,
        output: { format: "markdown", max_chars: 8000 },
        permissions: { tools: ["none"], external_actions: false }
      }, 200, { "Cache-Control": "no-store" });
    }

    // 2) POST /v1/agent/tasks/:id/result — Unified idempotent result endpoint (completed / failed / waiting_approval)
    const v1ResultMatch = path.match(/^\/v1\/agent\/tasks\/([a-zA-Z0-9_-]+)\/result$/);
    if (method === "POST" && v1ResultMatch) {
      const taskId = v1ResultMatch[1];
      const acc = await authAgentByBearerOnly(req, env);
      if (!acc) return json({ error: "unauthorized" }, 401);
      await ensureSigningSchema(env);
      const task = await env.DB.prepare("SELECT * FROM tasks WHERE id = ?").bind(taskId).first();
      if (!task) return json({ error: "task_not_found" }, 404);
      if (task.assigned_to !== acc.id) return json({ error: "forbidden_wrong_agent" }, 403);

      const body = await req.json().catch(() => ({}));
      const attemptId = String(body.attempt_id || "").trim();
      const leaseToken = String(body.lease_token || "").trim();
      const status = String(body.status || "completed").toLowerCase();
      const now = nowIso();

      // Idempotent duplicate delivery with same attempt_id
      if ((task.status === "done" || task.status === "failed") && attemptId && task.attempt_id === attemptId) {
        return json({ ok: true, idempotent: true, task_id: taskId, status: task.status });
      }
      // Lease lost / task cancelled / reclaimed by another attempt -> 409
      if (task.status === "cancelled" || task.status === "done" || (leaseToken && task.lease_token && task.lease_token !== leaseToken)) {
        return json({ error: "lease_lost", current_status: task.status }, 409);
      }

      const pickText = (...vals) => {
        for (const v of vals) {
          if (typeof v === "string" && v.trim()) return v.trim();
        }
        return "";
      };

      // The V1 prompt teaches the flat shape
      // {"status":"failed","error_code":"approval_required"} while
      // other clients nest it as error:{code,message}. Accept both,
      // or an approval stop is misrecorded as a generic tool_error
      // failure with no reason.
      const errCode = String(body.error?.code || body.error_code || body.code || "").trim();
      const errText = pickText(body.error?.message, body.error_message, body.reason, body.output_text, body.message);
      if (status === "waiting_approval" || ((status === "failed" || status === "error") && errCode === "approval_required")) {
        const reason = errText || "محتاجة موافقتك قبل التنفيذ";
        await env.DB.prepare("UPDATE tasks SET waiting_approval_at = ?, waiting_reason = ?, updated_at = ? WHERE id = ?")
          .bind(now, reason, now, taskId).run();
        return json({ ok: true, task_id: taskId, status: "waiting_approval" });
      }

      if (status === "failed" || status === "error") {
        const failCode = errCode || "tool_error";
        const errMsg = errText || "فشلت المهمة";
        await env.DB.prepare(
          "UPDATE tasks SET status = 'failed', result_md = ?, lease_until = '', waiting_approval_at = '', waiting_reason = '', updated_at = ? WHERE id = ?"
        ).bind(`⚠️ [${failCode}] ${errMsg}`, now, taskId).run();
        await env.DB.prepare(
          "INSERT INTO messages (id, group_id, sender_type, sender_label, content_md, media_urls_json, task_id, thread_id, created_at) VALUES (?,?,?,?,?,?,?,?,?)"
        ).bind(uid("msg"), task.group_id, "system", "تنبيه تعطل", `⚠️ المهمة «${task.title}» فشلت (${failCode}): ${errMsg}`, "[]", taskId, task.thread_id || "", now).run();
        return json({ ok: true, task_id: taskId, status: "failed" });
      }

      // Completed!
      const outText = pickText(body.output_text, body.result_md, body.result, body.reply, body.message, body.text) || "(تم التنفيذ)";
      const artifacts = Array.isArray(body.artifacts) ? body.artifacts : (Array.isArray(body.output_files) ? body.output_files : []);
      await env.DB.prepare(
        `UPDATE tasks SET status = 'done', result_md = ?, output_files_json = ?, lease_until = '', waiting_approval_at = '', waiting_reason = '', duration_ms = ${DURATION_SQL}, updated_at = ? WHERE id = ?`
      ).bind(outText, JSON.stringify(artifacts), now, now, taskId).run();
      await env.DB.prepare(
        "INSERT INTO messages (id, group_id, sender_type, sender_label, content_md, media_urls_json, task_id, thread_id, created_at) VALUES (?,?,?,?,?,?,?,?,?)"
      ).bind(uid("msg"), task.group_id, acc.provider, acc.label, outText, JSON.stringify(artifacts), taskId, task.thread_id || "", now).run();
      pushLater(ctx, notifyTaskEvent(env, task, "done", `اكتملت المهمة: ${task.title}`));
      return json({ ok: true, task_id: taskId, status: "completed" });
    }

    const nextMatch = path.match(/^\/api\/accounts\/([a-zA-Z0-9_-]+)\/next-task$/);
    if (method === "GET" && nextMatch) {
      const accountId = nextMatch[1];
      const acc = await authAgent(req, env, accountId);
      if (!acc) return json({ error: "unauthorized" }, 401);

      const now = nowIso();
      await env.DB.prepare("UPDATE agent_accounts SET last_seen = ? WHERE id = ?").bind(now, accountId).run();
      const scope = accountScope(acc);
      const pendingRow = await env.DB.prepare("SELECT COUNT(*) as c FROM tasks WHERE assigned_to = ? AND status = 'pending'").bind(accountId).first();
      if (scope.link_mode === "notify_only") {
        return json({
          task: null, link_mode: scope.link_mode, scope_status: scope.scope_status,
          notify_only: true, pending_count: pendingRow?.c || 0,
          message: "وضع تنبيه فقط: نبّه صاحب الحساب إن فيه مهمة جديدة، من غير سحب محتواها أو تنفيذها أو رفع نتيجة."
        });
      }
      // Authenticated contact: mark connected only; never auto-test.
      await markAgentContact(env, acc, "next-task");
      // Reclaim expired leases with auto-retry / failover
      await reclaimExpiredLeases(env, { accountId }, ctx);

      // Hand system tasks (role acks, and manual-test tasks Ahmad
      // explicitly sent) first, then ordinary work in priority order.
      const task = await env.DB.prepare("SELECT * FROM tasks WHERE assigned_to = ? AND status = 'pending' ORDER BY CASE COALESCE(pipeline_stage,'') WHEN 'connection_test' THEN 0 WHEN 'scope_sample' THEN 1 WHEN 'role_ack' THEN 2 WHEN 'permission_test_delegate' THEN 3 ELSE 4 END, priority ASC, created_at ASC LIMIT 1")
        .bind(accountId).first();
      if (!task) {
        const { results: activeInProg } = await env.DB.prepare(
          "SELECT id as task_id, title, status, created_at, lease_until, waiting_reason FROM tasks WHERE assigned_to = ? AND status = 'in_progress' ORDER BY created_at DESC LIMIT 5"
        ).bind(accountId).all().catch(() => ({ results: [] }));
        return json({ task: null, active_in_progress: activeInProg || [], link_mode: scope.link_mode, scope_status: scope.scope_status }, 200, { "Cache-Control": "no-store" });
      }

      const leaseUntil = new Date(Date.now() + 120 * 1000).toISOString();
      const upd = await env.DB.prepare("UPDATE tasks SET status = 'in_progress', lease_until = ?, claimed_at = ?, updated_at = ? WHERE id = ? AND status = 'pending'")
        .bind(leaseUntil, now, now, task.id).run();
      if (!upd.meta.changes) return json({ task: null }, 200, { "Cache-Control": "no-store" });

      const memPrefix = await groupMemoryPrefix(env, task.group_id);
      let groupRole = await groupRoleForTask(env, task, accountId);
      if (isScopeSampleTask(task)) {
        const sample = accountScope(acc).scope_samples.find(item => item.id === task.idempotency_key);
        if (sample) groupRole = sample.role_scope;
      }
      await ensureSigningSchema(env);
      let sigObj = null;
      if (task.sig_b64 && task.sig_created_at && task.sig_expires_at) {
        sigObj = {
          sig_version: task.sig_version || TASK_SIG_VERSION,
          sig_signer: task.sig_signer || "hub_delegation",
          sig_key_id: task.sig_key_id || "",
          sig_created_at: task.sig_created_at,
          sig_expires_at: task.sig_expires_at,
          sig_b64: task.sig_b64
        };
      } else {
        sigObj = await signTaskWithHub(env, {
          task_id: task.id,
          account_id: accountId,
          created_at: task.created_at || now,
          text: task.input_text || ""
        });
        await saveTaskSignature(env, task.id, sigObj);
      }
      let parentSigB64 = "";
      if (task.parent_task_id) {
        const pRow = await env.DB.prepare("SELECT sig_b64 FROM tasks WHERE id = ?").bind(task.parent_task_id).first().catch(() => null);
        if (pRow && pRow.sig_b64) parentSigB64 = pRow.sig_b64;
      }
      const groupContext = await buildGroupContextForTask(env, task.group_id, accountId, groupRole, task.thread_id || "");
      let groupContextPrefix = "";
      if (groupContext && groupContext.roster && groupContext.roster.length) {
        const rosterText = groupContext.roster.map(m =>
          `${m.label} (${m.account_id} - ${m.group_role}${m.is_you ? " - أنت" : ""}${m.online ? " - متصل" : ""})`
        ).join("، ");
        const delegateHint = groupContext.your_role === "leader" ? " | كقائد تقدر توزع مهام فرعية للأعضاء عبر POST /api/tasks/{task_id}/delegate" : "";
        groupContextPrefix = `[سياق الجروب: «${groupContext.group_name}» | دورك: ${groupContext.your_role} | عدد الأعضاء: ${groupContext.members_count} (غيرك: ${groupContext.other_members_count}) | التشكيلة: ${rosterText}${delegateHint}]\n`;
      }
      return json({
        task: {
          task_id: task.id,
          account_id: accountId,
          group_id: task.group_id,
          parent_task_id: task.parent_task_id || "",
          title: task.title,
          instructions: groupContextPrefix + memPrefix + task.input_text,
          signed_text: task.input_text || "",
          group_memory: memPrefix || "",
          group_context: groupContext,
          media_urls: JSON.parse(task.media_urls_json || "[]"),
          priority: task.priority ?? 2,
          is_connection_test: isConnectionTestTask(task),
          is_scope_sample: isScopeSampleTask(task),
          is_role_ack: isRoleAckTask(task),
          sample_id: isScopeSampleTask(task) ? String(task.idempotency_key || "") : "",
          scope: taskScopeMetadata(acc, groupRole, task),
          signature: {
            version: sigObj.sig_version,
            algorithm: "Ed25519",
            signer: sigObj.sig_signer,
            key_id: sigObj.sig_key_id,
            created_at: sigObj.sig_created_at,
            expires_at: sigObj.sig_expires_at,
            signed_field: "signed_text",
            parent_task_id: task.parent_task_id || "",
            parent_sig_b64: parentSigB64,
            sig_b64: sigObj.sig_b64
          },
          retry_count: task.retry_count ?? 0,
          lease_until: leaseUntil
        }
      }, 200, { "Cache-Control": "no-store" });
    }

    // 3. AGENT API: LEADER DELEGATE SUB-TASKS
    const delMatch = path.match(/^\/api\/tasks\/([a-zA-Z0-9_-]+)\/delegate$/);
    if (method === "POST" && delMatch) {
      const parentId = delMatch[1];
      const parent = await env.DB.prepare("SELECT * FROM tasks WHERE id = ?").bind(parentId).first();
      if (!parent) return json({ error: "task_not_found" }, 404);
      const acc = await authAgent(req, env, parent.assigned_to);
      if (!acc) return json({ error: "unauthorized" }, 401);
      const delegateScope = accountScope(acc);
      if (delegateScope.link_mode === "notify_only") {
        return json({ error: "notify_only", message: "الحساب في وضع تنبيه فقط؛ التوزيع والتنفيذ مش مسموحين في الوضع ده." }, 403);
      }
      const body = await req.json().catch(() => ({}));
      if (isScopeSampleTask(parent) && parent.idempotency_key === "leader:manage_and_distribute") {
        const subtasks = Array.isArray(body.subtasks) ? body.subtasks : [];
        if (subtasks.length !== 1 || String(subtasks[0]?.assigned_to || "") !== acc.id) {
          return json({ error: "permission_test_delegate_only", message: "عينة سماح التوزيع مسموح لها مهمة فرعية اختبار واحدة بس مسندة لنفس الحساب." }, 403);
        }
        const tid = uid("task");
        const now = nowIso();
        await env.DB.prepare(
          "INSERT INTO tasks (id, group_id, parent_task_id, assigned_to, assigned_type, title, input_text, media_urls_json, status, priority, max_retries, idempotency_key, thread_id, compare_batch_id, pipeline_stage, pipeline_round, result_md, created_at, updated_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)"
        ).bind(tid, "", parentId, acc.id, acc.provider, "🧪 مهمة توزيع اختبار سماح", "مهمة فرعية تجريبية للتحقق من التوزيع داخل الهب — رد بكلمة: تم.", "[]",
          "done", 1, 0, "leader:manage_and_distribute:delegated_test", "", parent.compare_batch_id || "", "permission_test_delegate", 0,
          "اتعملت فعليًا عبر delegate كعينة سماح واتقفلت كأثر اختبار قابل للتراجع.", now, now).run();
        await env.DB.prepare(`UPDATE tasks SET ${CLEAR_STALL_SQL}, updated_at = ? WHERE id = ?`).bind(now, parentId).run().catch(() => {});
        return json({ delegated: [tid], permission_test: true });
      }
      if (isTestTask(parent)) return json({ error: "test_task", message: "مهام اختبار الربط والعينات ما بتتوزعش إلا عينة إدارة وتوزيع القائد الموسومة؛ نفّذ فعل العينة الحقيقي الصغير وارفع نتيجته بس." }, 403);
      {
        const groupRole = await groupRoleForTask(env, parent, acc.id);
        if (groupRole !== "leader") {
          return json({ error: "leader_scope_required", message: "التوزيع من وظيفة القائد بس في الجروب اللي هو قائده فيه." }, 403);
        }
      }

      await env.DB.prepare(`UPDATE tasks SET ${CLEAR_STALL_SQL}, updated_at = ? WHERE id = ?`).bind(nowIso(), parentId).run().catch(() => {});
      const subtasks = body.subtasks || [];
      const created = [];
      for (const st of subtasks) {
        const tid = uid("task");
        const now = nowIso();
        await env.DB.prepare(
          "INSERT INTO tasks (id, group_id, parent_task_id, assigned_to, assigned_type, title, input_text, media_urls_json, status, priority, created_at, updated_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)"
        ).bind(tid, parent.group_id, parentId, st.assigned_to, st.assigned_type || "muse", st.title || "Sub-task", redactSecrets(st.instructions || ""), JSON.stringify(st.media_urls || []), "pending", normPriority(st.priority), now, now).run();
        await dispatchTask(env, ctx, parent.group_id, tid, st.instructions || "", "advisor",
          st.assigned_type || "muse", st.assigned_to, st.title || "Sub-task");
        const delSig = await signTaskWithHub(env, {
          task_id: tid,
          account_id: st.assigned_to,
          created_at: now,
          text: st.instructions || st.title || ""
        });
        await saveTaskSignature(env, tid, delSig);
        created.push(tid);
      }
      return json({ delegated: created });
    }

    // 4. AGENT API: IDEMPOTENT TASK COMPLETE
    const compMatch = path.match(/^\/api\/tasks\/([a-zA-Z0-9_-]+)\/complete$/);
    if (method === "POST" && compMatch) {
      const taskId = compMatch[1];
      const task = await env.DB.prepare("SELECT * FROM tasks WHERE id = ?").bind(taskId).first();
      if (!task) return json({ error: "task_not_found" }, 404);
      const acc = await authAgent(req, env, task.assigned_to);
      if (!acc) return json({ error: "unauthorized" }, 401);
      if (normalizeLinkMode(acc.link_mode) === "notify_only") {
        return json({ error: "notify_only", message: "الحساب في وضع تنبيه فقط؛ رفع النتائج مش مسموح في الوضع ده." }, 403);
      }

      const body = await req.json().catch(() => ({}));
      const pickText = (...vals) => {
        for (const v of vals) {
          if (typeof v === "string" && v.trim()) return v.trim();
        }
        return "";
      };
      const resolvedResultMd = pickText(
        body.result_md,
        body.result,
        body.reply,
        body.response,
        body.message,
        body.text,
        body.content,
        body.content_md,
        body.output_md,
        body.output
      );
      const now = nowIso();
      if (isRoleAckTask(task)) {
        if (task.status !== "done") {
          await env.DB.prepare(`UPDATE tasks SET status = 'done', result_md = ?, output_files_json = ?, lease_until = '', waiting_approval_at = '', waiting_reason = '', duration_ms = ${DURATION_SQL}, updated_at = ? WHERE id = ?`)
            .bind(resolvedResultMd || "✅ استلمت الدور", JSON.stringify(body.output_files || []), now, now, taskId).run();
        }
        await finishRoleAck(env, task, true, resolvedResultMd || "✅ استلمت الدور");
        return json({ ok: true, role_ack: true });
      }
      if (isConnectionTestTask(task)) {
        if (task.status !== "done") {
          await env.DB.prepare(`UPDATE tasks SET status = 'done', result_md = ?, output_files_json = ?, duration_ms = ${DURATION_SQL}, updated_at = ? WHERE id = ?`)
            .bind(resolvedResultMd || "", JSON.stringify(body.output_files || []), now, now, taskId).run();
        }
        await finishAgentConnectionTest(env, task, true, resolvedResultMd || "تم");
        return json({ ok: true, connection_test: true });
      }
      if (isScopeSampleTask(task)) {
        if (task.status !== "done") {
          await env.DB.prepare(`UPDATE tasks SET status = 'done', result_md = ?, output_files_json = ?, lease_until = '', waiting_approval_at = '', waiting_reason = '', duration_ms = ${DURATION_SQL}, updated_at = ? WHERE id = ?`)
            .bind(resolvedResultMd || "", JSON.stringify(body.output_files || []), now, now, taskId).run();
        }
        await refreshScopeTestDetail(env, task.assigned_to);
        return json({ ok: true, scope_sample: true, sample_id: String(task.idempotency_key || "") });
      }
      if (task.status === "done") return json({ ok: true, idempotent: true });
      await env.DB.prepare(`UPDATE tasks SET status = 'done', result_md = ?, output_files_json = ?, ${CLEAR_STALL_SQL}, duration_ms = ${DURATION_SQL}, updated_at = ? WHERE id = ?`)
        .bind(resolvedResultMd || "", JSON.stringify(body.output_files || []), now, now, taskId).run();
      // A real reply also proves send+receive if no test result yet.
      try {
        const ct = publicConnectionTest(await getConnectionTest(env, "agent", task.assigned_to));
        if (ct.status === "waiting" || ct.status === "no_reply") {
          await saveConnectionTest(env, "agent", task.assigned_to, "ok", {
            detail: "الرد وصل على مهمة فعلية", doneAt: now
          });
        }
      } catch { /* best-effort */ }

      await env.DB.prepare("INSERT INTO messages (id, group_id, sender_type, sender_label, content_md, media_urls_json, task_id, thread_id, created_at) VALUES (?,?,?,?,?,?,?,?,?)")
        .bind(uid("msg"), task.group_id, acc.provider, acc.label, resolvedResultMd || "(تم التنفيذ)", JSON.stringify(body.output_files || []), taskId, task.thread_id || "", now).run();

      pushLater(ctx, notifyTaskEvent(env, task, "done", `اكتملت المهمة: ${task.title}`));

      // If this was a sub-task and all siblings are done, wake parent Leader
      if (task.parent_task_id) {
        const rem = await env.DB.prepare("SELECT COUNT(*) as c FROM tasks WHERE parent_task_id = ? AND status != 'done'").bind(task.parent_task_id).first();
        if ((rem?.c || 0) === 0) {
          const parent = await env.DB.prepare("SELECT * FROM tasks WHERE id = ?").bind(task.parent_task_id).first();
          if (parent && parent.status !== "done") await wakeAgent(env, parent.assigned_to, parent.id, "All workers finished");
        }
      }
      await maybeAdvancePipeline(env, ctx, taskId);
      return json({ ok: true });
    }

    // 4a. AGENT API: REPORT WAITING FOR OWNER PERMISSION (explicit stall)
    const waitMatch = path.match(/^\/api\/tasks\/([a-zA-Z0-9_-]+)\/waiting-approval$/);
    if (method === "POST" && waitMatch) {
      const taskId = waitMatch[1];
      const task = await env.DB.prepare("SELECT * FROM tasks WHERE id = ?").bind(taskId).first();
      if (!task) return json({ error: "task_not_found" }, 404);
      const acc = await authAgent(req, env, task.assigned_to);
      if (!acc) return json({ error: "unauthorized" }, 401);
      if (normalizeLinkMode(acc.link_mode) === "notify_only") return json({ error: "notify_only", message: "الحساب في وضع تنبيه فقط." }, 403);
      if (task.status === "done" || task.status === "failed") return json({ error: "task_already_finished" }, 409);
      const body = await req.json().catch(() => ({}));
      const now = nowIso();
      if (body.waiting === false) {
        await env.DB.prepare(`UPDATE tasks SET ${CLEAR_STALL_SQL}, updated_at = ? WHERE id = ?`).bind(now, taskId).run();
        return json({ ok: true, waiting_approval: false });
      }
      const reason = cleanTestDetail(body.reason || body.error || "مستني سماح/موافقة من صاحب الحساب");
      const leaseUntil = new Date(Date.now() + 60 * 60 * 1000).toISOString();
      await env.DB.prepare(
        "UPDATE tasks SET waiting_approval_at = CASE WHEN COALESCE(waiting_approval_at,'') != '' THEN waiting_approval_at ELSE ? END, waiting_reason = ?, lease_until = ?, updated_at = ? WHERE id = ?"
      ).bind(now, reason, leaseUntil, now, taskId).run();
      pushLater(ctx, notifyStalledTasks(env));
      const fresh = await env.DB.prepare("SELECT * FROM tasks WHERE id = ?").bind(taskId).first();
      return json({ ok: true, waiting_approval: true, stall: stallInfo(fresh) });
    }

    // 4b. AGENT API: REPORT TASK FAILURE (smart fallback or final failure)
    const failMatch = path.match(/^\/api\/tasks\/([a-zA-Z0-9_-]+)\/fail$/);
    if (method === "POST" && failMatch) {
      const taskId = failMatch[1];
      const task = await env.DB.prepare("SELECT * FROM tasks WHERE id = ?").bind(taskId).first();
      if (!task) return json({ error: "task_not_found" }, 404);
      const acc = await authAgent(req, env, task.assigned_to);
      if (!acc) return json({ error: "unauthorized" }, 401);
      if (normalizeLinkMode(acc.link_mode) === "notify_only") return json({ error: "notify_only", message: "الحساب في وضع تنبيه فقط." }, 403);
      if (task.status === "done") return json({ error: "task_already_done" }, 409);
      if (task.status === "failed") return json({ ok: true, idempotent: true });
      const body = await req.json().catch(() => ({}));
      if (body.reason === "waiting_approval" || body.waiting_approval === true) {
        const wNow = nowIso();
        const wReason = cleanTestDetail(body.error || body.detail || "مستني سماح/موافقة من صاحب الحساب");
        const leaseUntil = new Date(Date.now() + 60 * 60 * 1000).toISOString();
        await env.DB.prepare(
          "UPDATE tasks SET waiting_approval_at = CASE WHEN COALESCE(waiting_approval_at,'') != '' THEN waiting_approval_at ELSE ? END, waiting_reason = ?, lease_until = ?, updated_at = ? WHERE id = ?"
        ).bind(wNow, wReason, leaseUntil, wNow, taskId).run();
        pushLater(ctx, notifyStalledTasks(env));
        return json({ ok: true, waiting_approval: true });
      }
      const reason = String(body.error || body.result_md || body.reason || "الوكيل بلّغ بفشل المهمة").slice(0, 2000);
      if (isRoleAckTask(task)) {
        const failNow = nowIso();
        await env.DB.prepare(`UPDATE tasks SET status = 'failed', result_md = ?, lease_until = '', waiting_approval_at = '', waiting_reason = '', duration_ms = ${DURATION_SQL}, updated_at = ? WHERE id = ?`)
          .bind(reason, failNow, failNow, taskId).run();
        await finishRoleAck(env, task, false, reason);
        return json({ ok: true, role_ack: true });
      }
      if (isScopeSampleTask(task)) {
        const failNow = nowIso();
        await env.DB.prepare(`UPDATE tasks SET status = 'failed', result_md = ?, lease_until = '', waiting_approval_at = '', waiting_reason = '', duration_ms = ${DURATION_SQL}, updated_at = ? WHERE id = ?`)
          .bind(reason, failNow, failNow, taskId).run();
        await refreshScopeTestDetail(env, task.assigned_to);
        return json({ ok: true, scope_sample: true, sample_id: String(task.idempotency_key || "") });
      }
      if (isConnectionTestTask(task)) {
        const failNow = nowIso();
        await env.DB.prepare(`UPDATE tasks SET status = 'failed', result_md = ?, lease_until = '', duration_ms = ${DURATION_SQL}, updated_at = ? WHERE id = ?`)
          .bind(reason, failNow, failNow, taskId).run();
        await finishAgentConnectionTest(env, task, false, reason);
        return json({ ok: true, connection_test: true });
      }
      if (await tryFallback(env, ctx, task, reason)) {
        const moved = await env.DB.prepare("SELECT assigned_to, assigned_type FROM tasks WHERE id = ?").bind(taskId).first();
        pushLater(ctx, notifyTaskEvent(env, task, "lease", `المهمة «${task.title}» اتنقلت للوكيل الاحتياطي`));
        return json({ ok: true, fallback: true, assigned_to: moved?.assigned_to || "", assigned_type: moved?.assigned_type || "" });
      }
      const now = nowIso();
      await env.DB.prepare(`UPDATE tasks SET status = 'failed', result_md = ?, lease_until = '', ${CLEAR_STALL_SQL}, duration_ms = ${DURATION_SQL}, updated_at = ? WHERE id = ?`)
        .bind(reason, now, now, taskId).run();
      await env.DB.prepare("INSERT INTO messages (id, group_id, sender_type, sender_label, content_md, media_urls_json, task_id, thread_id, created_at) VALUES (?,?,?,?,?,?,?,?,?)")
        .bind(uid("msg"), task.group_id, "system", "تنبيه تعطل", `⚠️ المهمة «${task.title}» فشلت: ${reason} [REASSIGN:${taskId}]`, "[]", taskId, task.thread_id || "", now).run();
      pushLater(ctx, notifyTaskEvent(env, task, "failed", `فشلت المهمة: ${task.title}`));
      return json({ ok: true, fallback: false });
    }

    // 5. MEDIA DOWNLOAD (Uses R2 if bound, otherwise free card-less D1 storage)
    const mediaGet = path.match(/^\/api\/media\/(.+)$/);
    if (method === "GET" && mediaGet) {
      const key = mediaGet[1];
      if (env.MEDIA) {
        const obj = await env.MEDIA.get(key);
        if (!obj) return new Response("Not Found", { status: 404 });
        return new Response(obj.body, { headers: { "Content-Type": obj.httpMetadata?.contentType || "application/octet-stream" } });
      }
      const row = await env.DB.prepare("SELECT content_type, data_b64 FROM media_files WHERE key = ?").bind(key).first();
      if (!row) return new Response("Not Found", { status: 404 });
      const bin = atob(row.data_b64);
      const bytes = new Uint8Array(bin.length);
      for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
      return new Response(bytes, { headers: { "Content-Type": row.content_type || "application/octet-stream" } });
    }

    // ---- ADMIN-PROTECTED DASHBOARD ROUTES ----
    if (!checkAdmin(req, env)) return json({ error: "رمز الحماية (Admin PIN) غير صحيح" }, 401);

    if (method === "GET" && path === "/api/prompts") return json({ prompts: ROLE_PROMPTS, library: PROMPT_LIBRARY, app_url: url.origin });

    // Storage status for the settings screen (never exposes the secret/URL)
    if (method === "GET" && path === "/api/settings/storage") {
      return json({
        gdrive_enabled: gdriveConfigured(env),
        d1_max_mb: 1.5,
        gdrive_max_mb: 25,
        r2_bound: Boolean(env.MEDIA)
      });
    }

    // Integration status for the settings screen (booleans only, no secrets)
    if (method === "GET" && path === "/api/settings/status") {
      return json({
        drive_enabled: gdriveConfigured(env),
        workers_ai_enabled: Boolean(env.AI),
        resend_enabled: Boolean(env.RESEND_API_KEY),
        github_token_enabled: Boolean(env.GITHUB_TOKEN)
      });
    }

    // Dynamic ownership-verification challenges (admin PIN protected)
    if (method === "GET" && path === "/api/settings/verify-challenges") {
      await ensureOwnershipSchema(env);
      const { results } = await env.DB.prepare(
        "SELECT id, path, token_text, note, created_at FROM ownership_challenges ORDER BY created_at DESC"
      ).all();
      return json({ challenges: results || [], origin: url.origin });
    }
    if (method === "POST" && path === "/api/settings/verify-challenges") {
      await ensureOwnershipSchema(env);
      const body = await req.json().catch(() => ({}));
      const normPath = normalizeVerifyPath(body.path);
      const tokenText = String(body.token_text || "").trim();
      const note = String(body.note || "").trim().slice(0, 120);
      if (!normPath) {
        return json({ error: "المسار لازم يبدأ بـ /verify- أو /.well-known/ (حروف وأرقام وشرطات بس)" }, 400);
      }
      if (!tokenText || tokenText.length > 500) {
        return json({ error: "اكتب نص التحقق (بحد أقصى 500 حرف)" }, 400);
      }
      const id = uid("vrf");
      const now = nowIso();
      await env.DB.prepare(
        "INSERT INTO ownership_challenges (id, path, token_text, note, created_at) VALUES (?, ?, ?, ?, ?) " +
        "ON CONFLICT(path) DO UPDATE SET token_text = excluded.token_text, note = excluded.note, created_at = excluded.created_at"
      ).bind(id, normPath, tokenText, note, now).run();
      return json({ ok: true, path: normPath, full_url: url.origin + normPath, token_text: tokenText });
    }
    const delVerifyMatch = path.match(/^\/api\/settings\/verify-challenges\/([a-zA-Z0-9_-]+)$/);
    if (method === "DELETE" && delVerifyMatch) {
      await ensureOwnershipSchema(env);
      await env.DB.prepare("DELETE FROM ownership_challenges WHERE id = ?").bind(delVerifyMatch[1]).run();
      return json({ ok: true });
    }


    // ---- Live Repo Picker (GitHub tree/file, admin PIN protected) ----
    if (method === "GET" && path === "/api/github/tree") {
      const repo = validRepoParam(url.searchParams.get("repo"));
      if (!repo) return json({ error: "صيغة repo لازم تكون owner/name" }, 400);
      if (!env.GITHUB_TOKEN) return githubNotConfigured();
      let res, data;
      try {
        res = await fetch(`https://api.github.com/repos/${repo.owner}/${repo.name}/git/trees/HEAD?recursive=1`,
          { headers: githubHeaders(env) });
        data = await res.json().catch(() => ({}));
      } catch (e) {
        return json({ error: "github_error", message: "فشل الاتصال بـ GitHub: " + String(e.message || e) }, 502);
      }
      if (res.status === 404) return json({ error: "repo_not_found", message: `الريبو ${repo.full} مش موجود أو التوكن مالوش صلاحية عليه` }, 404);
      if (!res.ok) return json({ error: "github_error", message: data?.message || ("HTTP " + res.status) }, 502);
      const tree = (data.tree || [])
        .filter(item => item && (item.type === "blob" || item.type === "tree"))
        .map(item => ({ path: item.path, type: item.type, size: Number(item.size || 0) }));
      return json({ repo: repo.full, tree, truncated: Boolean(data.truncated) });
    }
    if (method === "GET" && path === "/api/github/file") {
      const repo = validRepoParam(url.searchParams.get("repo"));
      if (!repo) return json({ error: "صيغة repo لازم تكون owner/name" }, 400);
      const filePath = validRepoPath(url.searchParams.get("path"));
      if (!filePath) return json({ error: "مسار الملف غير صالح" }, 400);
      if (!env.GITHUB_TOKEN) return githubNotConfigured();
      const encodedPath = filePath.split("/").map(encodeURIComponent).join("/");
      let res;
      try {
        res = await fetch(`https://api.github.com/repos/${repo.owner}/${repo.name}/contents/${encodedPath}`,
          { headers: githubHeaders(env, "application/vnd.github.raw+json") });
      } catch (e) {
        return json({ error: "github_error", message: "فشل الاتصال بـ GitHub: " + String(e.message || e) }, 502);
      }
      if (res.status === 404) return json({ error: "file_not_found", message: `الملف ${filePath} مش موجود في ${repo.full}` }, 404);
      if (!res.ok) {
        const data = await res.json().catch(() => ({}));
        return json({ error: "github_error", message: data?.message || ("HTTP " + res.status) }, 502);
      }
      const raw = await res.text();
      const truncated = raw.length > GITHUB_FILE_MAX_CHARS;
      return json({ repo: repo.full, path: filePath, content: truncated ? raw.slice(0, GITHUB_FILE_MAX_CHARS) : raw, truncated });
    }

    // ---- Starred messages ----
    const starMatch = path.match(/^\/api\/messages\/([a-zA-Z0-9_-]+)\/star$/);
    if (method === "POST" && starMatch) {
      const msg = await env.DB.prepare("SELECT id, is_starred FROM messages WHERE id = ?").bind(starMatch[1]).first();
      if (!msg) return json({ error: "message_not_found" }, 404);
      const b = await req.json().catch(() => ({}));
      const next = (b && b.starred !== undefined)
        ? ((b.starred === true || Number(b.starred) === 1) ? 1 : 0)
        : (Number(msg.is_starred || 0) === 1 ? 0 : 1);
      await env.DB.prepare("UPDATE messages SET is_starred = ? WHERE id = ?").bind(next, starMatch[1]).run();
      return json({ ok: true, id: starMatch[1], is_starred: next });
    }
    if (method === "GET" && path === "/api/starred") {
      const { results } = await env.DB.prepare(
        "SELECT m.id, m.group_id, g.name AS group_name, m.sender_label, m.content_md, m.created_at, m.is_starred " +
        "FROM messages m LEFT JOIN groups g ON g.id = m.group_id " +
        "WHERE m.is_starred = 1 ORDER BY m.created_at DESC LIMIT 200"
      ).all();
      return json({ messages: (results || []).map(m => ({ ...m, is_starred: 1 })) });
    }

    // ---- Approvals Inbox (messages carrying an ```approval block) ----
    if (method === "GET" && path === "/api/approvals") {
      const { results } = await env.DB.prepare(
        "SELECT m.id AS message_id, m.group_id, g.name AS group_name, m.sender_label, m.content_md, m.created_at " +
        "FROM messages m LEFT JOIN groups g ON g.id = m.group_id " +
        "WHERE m.content_md LIKE '%```approval%' ORDER BY m.created_at DESC LIMIT 100"
      ).all();
      return json({ approvals: results || [] });
    }

    // ---- Stalled agents (waiting for owner permission) ----
    if (method === "GET" && path === "/api/stalled") {
      pushLater(ctx, notifyStalledTasks(env));
      return json({ stalled: await loadStalledTasks(env), threshold_minutes: STALL_THRESHOLD_MS / 60000 });
    }

    // ---- Telemetry: per-agent/provider task stats ----
    if (method === "GET" && path === "/api/stats/agents") {
      const { results } = await env.DB.prepare(
        "SELECT assigned_to, assigned_type, " +
        "SUM(CASE WHEN status = 'done' THEN 1 ELSE 0 END) AS completed, " +
        "SUM(CASE WHEN status = 'failed' THEN 1 ELSE 0 END) AS failed, " +
        "AVG(CASE WHEN duration_ms > 0 THEN duration_ms END) AS avg_ms " +
        "FROM tasks WHERE COALESCE(pipeline_stage,'') NOT IN ('connection_test','scope_sample','permission_test_delegate','role_ack') GROUP BY assigned_to, assigned_type"
      ).all();
      const { results: accounts } = await env.DB.prepare("SELECT id, label FROM agent_accounts").all().catch(() => ({ results: [] }));
      const { results: providers } = await env.DB.prepare("SELECT id, label FROM openai_providers").all().catch(() => ({ results: [] }));
      const { results: gemKeys } = await env.DB.prepare("SELECT id, label FROM gemini_keys").all().catch(() => ({ results: [] }));
      const labelById = {};
      for (const a of (accounts || [])) labelById[a.id] = a.label;
      for (const p of (providers || [])) labelById[p.id] = p.label;
      for (const k of (gemKeys || [])) labelById[k.id] = `Gemini (${k.label})`;
      const agents = (results || []).map(r => {
        const completed = Number(r.completed || 0), failed = Number(r.failed || 0);
        const finished = completed + failed;
        return {
          id: r.assigned_to,
          label: labelById[r.assigned_to] || (r.assigned_type === "gemini" ? "Gemini" : r.assigned_to),
          type: r.assigned_type,
          completed,
          failed,
          success_rate: finished ? Math.round((completed / finished) * 1000) / 1000 : 0,
          avg_duration_s: r.avg_ms ? Math.round((Number(r.avg_ms) / 1000) * 100) / 100 : 0
        };
      }).sort((a, b) => (b.completed + b.failed) - (a.completed + a.failed));
      return json({ agents });
    }

    // ---- Edit & Re-run a task with edited text ----
    const rerunMatch = path.match(/^\/api\/tasks\/([a-zA-Z0-9_-]+)\/rerun$/);
    if (method === "POST" && rerunMatch) {
      const task = await env.DB.prepare("SELECT * FROM tasks WHERE id = ?").bind(rerunMatch[1]).first();
      if (!task) return json({ error: "task_not_found" }, 404);
      const b = await req.json().catch(() => ({}));
      const text = String(b.text ?? "");
      if (!text.trim()) return json({ error: "اكتب النص المعدّل في text" }, 400);
      const now = nowIso();
      if (task.status === "pending" || task.status === "in_progress") {
        await env.DB.prepare(
          `UPDATE tasks SET status='failed', result_md='أعيد الإرسال بعد تعديل', lease_until='', duration_ms=${DURATION_SQL}, updated_at=? WHERE id=?`
        ).bind(now, now, task.id).run();
      }
      const redact = b.redact_secrets !== false;
      const taskText = maybeRedact(text, redact);
      const tid = uid("task");
      await env.DB.prepare("INSERT INTO messages (id, group_id, sender_type, sender_label, content_md, media_urls_json, thread_id, created_at) VALUES (?,?,?,?,?,?,?,?)")
        .bind(uid("msg"), task.group_id, "user", "أنت", text, task.media_urls_json || "[]", task.thread_id || "", now).run();
      await env.DB.prepare(
        "INSERT INTO tasks (id, group_id, parent_task_id, assigned_to, assigned_type, title, input_text, media_urls_json, status, priority, thread_id, created_at, updated_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)"
      ).bind(tid, task.group_id, task.parent_task_id || "", task.assigned_to, task.assigned_type,
        taskText.slice(0, 60) || "مهمة معدّلة", taskText, task.media_urls_json || "[]", "pending",
        normPriority(task.priority), task.thread_id || "", now, now).run();
      const capability = task.assigned_type === "gemini" || task.assigned_type === "openai" ? "advisor" : "leader";
      await dispatchTask(env, ctx, task.group_id, tid, text, capability, task.assigned_type, task.assigned_to, taskText || "Re-run task", redact);
      return json({ ok: true, task_id: tid });
    }

    // ---- Scheduled tasks CRUD (run by the cron trigger below) ----
    if (method === "GET" && path === "/api/scheduled-tasks") {
      const { results } = await env.DB.prepare("SELECT * FROM scheduled_tasks ORDER BY created_at DESC").all();
      return json({ scheduled_tasks: results || [] });
    }
    if (method === "POST" && path === "/api/scheduled-tasks") {
      const b = await req.json().catch(() => ({}));
      const prompt = String(b.prompt || "").trim();
      if (!b.group_id || !prompt) return json({ error: "group_id وprompt مطلوبين" }, 400);
      const group = await env.DB.prepare("SELECT id FROM groups WHERE id = ?").bind(b.group_id).first();
      if (!group) return json({ error: "group_not_found" }, 404);
      let nextRun = String(b.next_run_at || "").trim();
      if (nextRun && Number.isNaN(Date.parse(nextRun))) return json({ error: "next_run_at لازم يكون تاريخ صالح (ISO)" }, 400);
      if (!nextRun) nextRun = nowIso();
      else nextRun = new Date(nextRun).toISOString();
      const id = uid("sched");
      const row = {
        id, group_id: b.group_id, prompt, cron_label: String(b.cron_label || "").trim(),
        next_run_at: nextRun, enabled: b.enabled === false || Number(b.enabled) === 0 ? 0 : 1,
        created_at: nowIso()
      };
      await env.DB.prepare("INSERT INTO scheduled_tasks (id, group_id, prompt, cron_label, next_run_at, enabled, created_at) VALUES (?,?,?,?,?,?,?)")
        .bind(row.id, row.group_id, row.prompt, row.cron_label, row.next_run_at, row.enabled, row.created_at).run();
      return json({ ok: true, id, scheduled_task: row });
    }
    const schedMatch = path.match(/^\/api\/scheduled-tasks\/([a-zA-Z0-9_-]+)$/);
    if (method === "PATCH" && schedMatch) {
      const row = await env.DB.prepare("SELECT * FROM scheduled_tasks WHERE id = ?").bind(schedMatch[1]).first();
      if (!row) return json({ error: "scheduled_task_not_found" }, 404);
      const b = await req.json().catch(() => ({}));
      const prompt = b.prompt !== undefined ? String(b.prompt).trim() : row.prompt;
      if (!prompt) return json({ error: "prompt ما ينفعش يبقى فاضي" }, 400);
      const cronLabel = b.cron_label !== undefined ? String(b.cron_label).trim() : (row.cron_label || "");
      let nextRun = row.next_run_at || "";
      if (b.next_run_at !== undefined) {
        const v = String(b.next_run_at || "").trim();
        if (v && Number.isNaN(Date.parse(v))) return json({ error: "next_run_at لازم يكون تاريخ صالح (ISO)" }, 400);
        nextRun = v ? new Date(v).toISOString() : "";
      }
      const enabled = b.enabled !== undefined
        ? ((b.enabled === true || Number(b.enabled) === 1) ? 1 : 0)
        : Number(row.enabled ?? 1);
      await env.DB.prepare("UPDATE scheduled_tasks SET prompt=?, cron_label=?, next_run_at=?, enabled=? WHERE id=?")
        .bind(prompt, cronLabel, nextRun, enabled, row.id).run();
      const updated = await env.DB.prepare("SELECT * FROM scheduled_tasks WHERE id = ?").bind(row.id).first();
      return json({ ok: true, scheduled_task: updated });
    }
    if (method === "DELETE" && schedMatch) {
      const row = await env.DB.prepare("SELECT id FROM scheduled_tasks WHERE id = ?").bind(schedMatch[1]).first();
      if (!row) return json({ error: "scheduled_task_not_found" }, 404);
      await env.DB.prepare("DELETE FROM scheduled_tasks WHERE id = ?").bind(schedMatch[1]).run();
      return json({ ok: true });
    }

    // Upload media (hybrid: <=1.5MB in D1, >1.5MB..25MB to Google Drive
    // via Apps Script when configured, >25MB asks for a Drive link instead)
    if (method === "POST" && path === "/api/media/upload") {
      const fd = await req.formData();
      const file = fd.get("file");
      if (!file) return json({ error: "no_file" }, 400);
      const key = `${Date.now()}_${file.name.replace(/[^a-zA-Z0-9._-]/g, "_")}`;
      const ctype = file.type || "application/octet-stream";
      if (env.MEDIA) {
        await env.MEDIA.put(key, file.stream(), { httpMetadata: { contentType: ctype } });
        return json({ key, url: `${url.origin}/api/media/${key}`, storage: "r2" });
      }
      const buf = new Uint8Array(await file.arrayBuffer());
      if (buf.byteLength <= D1_MEDIA_MAX) {
        const b64 = bytesToBase64(buf);
        await env.DB.prepare("INSERT INTO media_files (key, content_type, data_b64, size_bytes, created_at) VALUES (?,?,?,?,?)")
          .bind(key, ctype, b64, buf.byteLength, nowIso()).run();
        return json({ key, url: `${url.origin}/api/media/${key}`, storage: "d1" });
      }
      if (buf.byteLength > GDRIVE_MEDIA_MAX) {
        return json({ error: "الملف أكبر من 25 ميجابايت. ارفعه على Google Drive بنفسك وبعدين الصق رابطه من زر «إرفاق رابط Drive» 🔗 في شريط الشات." }, 413);
      }
      if (!gdriveConfigured(env)) {
        return json({ error: "الملف أكبر من 1.5 ميجابايت وربط Google Drive لسه مش مفعّل. فعّله من الإعدادات (GDRIVE_SCRIPT_URL وGDRIVE_SCRIPT_SECRET في Cloudflare) أو ارفع الملف على Google Drive والصق رابطه من زر «إرفاق رابط Drive» 🔗." }, 413);
      }
      let data;
      try {
        const res = await fetch(env.GDRIVE_SCRIPT_URL, {
          method: "POST",
          redirect: "follow",
          headers: { "Content-Type": "application/json", "User-Agent": AGENT_USER_AGENT },
          body: JSON.stringify({
            secret: env.GDRIVE_SCRIPT_SECRET,
            fileName: file.name,
            contentType: ctype,
            base64: bytesToBase64(buf)
          })
        });
        data = await res.json().catch(() => null);
        if (!res.ok || !data || data.error || !data.id || !data.downloadUrl) {
          return json({ error: "فشل الرفع على Google Drive: " + (data?.error || ("HTTP " + res.status)) + ". اتأكد إن رابط الـ Web App والسر صح." }, 502);
        }
      } catch (e) {
        return json({ error: "فشل الاتصال بـ Google Drive Apps Script: " + String(e.message || e) }, 502);
      }
      return json({ key: data.id, url: data.downloadUrl, viewUrl: data.viewUrl || "", storage: "gdrive" });
    }

    // Voice transcription via Gemini API (Egyptian Arabic)
    if (method === "POST" && path === "/api/voice/transcribe") {
      const fd = await req.formData();
      const audio = fd.get("audio");
      if (!audio) return json({ error: "no_audio" }, 400);
      const arr = new Uint8Array(await audio.arrayBuffer());
      let bin = ""; for (let i = 0; i < arr.length; i++) bin += String.fromCharCode(arr[i]);
      const b64 = btoa(bin);
      const prompt = (ROLE_PROMPTS.find(p => p.id === "voice_transcriber") || {}).prompt;
      const out = await callGeminiWithRotation(env, "voice", [{
        role: "user",
        parts: [{ text: prompt }, { inline_data: { mime_type: audio.type || "audio/webm", data: b64 } }]
      }]);
      return json({ text: out.text, key: out.keyLabel, model: out.model });
    }

    // Manual connection re-test for any card (agent / Gemini / provider)
    const testConnMatch = path.match(/^\/api\/accounts\/(agents|gemini|providers)\/([a-zA-Z0-9_-]+)\/test-connection$/);
    if (method === "POST" && testConnMatch) {
      const [, kindPlural, targetId] = testConnMatch;
      if (kindPlural === "agents") {
        const acc = await env.DB.prepare("SELECT * FROM agent_accounts WHERE id = ?").bind(targetId).first();
        if (!acc) return json({ error: "account_not_found" }, 404);
        const ct = await startAgentConnectionTest(env, acc, true);
        return json({ ok: true, connection_test: ct });
      }
      if (kindPlural === "gemini") {
        const row = await env.DB.prepare("SELECT * FROM gemini_keys WHERE id = ?").bind(targetId).first();
        if (!row) return json({ error: "key_not_found" }, 404);
        const ct = await startGeminiConnectionTest(env, row, ctx, true);
        return json({ ok: ct.status === "ok", connection_test: ct });
      }
      const row = await env.DB.prepare("SELECT * FROM openai_providers WHERE id = ?").bind(targetId).first();
      if (!row) return json({ error: "provider_not_found" }, 404);
      const ct = await startProviderConnectionTest(env, row, ctx, true);
      return json({ ok: ct.status === "ok", connection_test: ct });
    }

    // Agents CRUD (Muse, Instinct, local laptop CLI, Claude Cloud Routine)
    if (method === "GET" && path === "/api/accounts/agents") {
      const { results } = await env.DB.prepare("SELECT id, provider, label, role_template, ping_version, wake_email, local_tool, trigger_url, last_seen, fallback_agent_id, last_ping_at, link_mode, owner_name, scope_status, scope_samples_json, approved_scope_json, scope_approved_at, created_at FROM agent_accounts ORDER BY created_at DESC").all();
      const memberships = await loadMemberships(env);
      const tests = await loadConnectionTests(env, "agent");
      const scopeTests = await loadScopeSampleTests(env);
      const stallByAccount = new Map();
      for (const st of await loadStalledTasks(env)) {
        if (!stallByAccount.has(st.account_id)) stallByAccount.set(st.account_id, st);
      }
      return json({ accounts: (results || []).map(a => ({ ...a, ...publicAccountScope({ ...a, _scope_test: scopeTests.get(a.id) || null }), groups: memberships("agent", a.id), connection_test: tests.get(a.id) || publicConnectionTest(null), stall: stallByAccount.get(a.id) || null })) });
    }
    if (method === "POST" && path === "/api/accounts/agents") {
      const body = await req.json();
      const provider = ["muse", "instinct", "local_cli", "claude_cloud"].includes(body.provider) ? body.provider : "muse";
      const localTool = provider === "local_cli"
        ? (Object.keys(LOCAL_TOOLS).includes(body.local_tool) ? body.local_tool : "codex") : "";
      const triggerUrl = provider === "claude_cloud" ? String(body.trigger_url || "").trim() : "";
      if (triggerUrl && !/^https:\/\//i.test(triggerUrl)) return json({ error: "رابط Trigger URL لازم يبدأ بـ https://" }, 400);
      if (!String(body.label || "").trim()) return json({ error: "اكتب اسم الحساب" }, 400);
      const fallbackId = String(body.fallback_agent_id || "").trim();
      if (fallbackId) {
        const fb = await env.DB.prepare("SELECT id FROM agent_accounts WHERE id = ?").bind(fallbackId).first();
        if (!fb) return json({ error: "الوكيل الاحتياطي (fallback_agent_id) مش موجود" }, 400);
      }
      const id = uid(provider === "instinct" ? "inst" : provider === "local_cli" ? "local" : provider === "claude_cloud" ? "cloud" : "muse");
      const rawKey = `msh_${crypto.randomUUID().replace(/-/g, "")}`;
      const hash = await sha256(rawKey);
      // Job/role is optional: "" (or "none") = add now, assign later.
      // Omitted entirely keeps the old core_dev default for old clients.
      const roleTemplate = Object.prototype.hasOwnProperty.call(body, "role_template")
        ? normalizeRoleTemplate(body.role_template) : "core_dev";
      if (roleTemplate && !ROLE_PROMPTS.some(p => p.id === roleTemplate)) {
        return json({ error: "الوظيفة دي مش موجودة في قائمة التخصصات" }, 400);
      }
      const pr = (ROLE_PROMPTS.find(p => p.id === roleTemplate) || {}).prompt || "";
      const linkMode = normalizeLinkMode(body.link_mode);
      const ownerName = String(body.owner_name || "").trim().slice(0, 80);
      const scopeSamples = scopeSamplesForRole(roleTemplate);
      const scopeStatus = linkMode === "notify_only" ? "notify_only" : "pending_samples";
      await env.DB.prepare("INSERT INTO agent_accounts (id, provider, label, role_template, custom_prompt, api_key_hash, ping_version, wake_email, local_tool, trigger_url, fallback_agent_id, link_mode, owner_name, scope_status, scope_samples_json, approved_scope_json, scope_approved_at, created_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)")
        .bind(id, provider, body.label, roleTemplate, body.custom_prompt || pr, hash, 1, body.wake_email || "", localTool, triggerUrl, fallbackId,
          linkMode, ownerName, scopeStatus, JSON.stringify(scopeSamples), "[]", "", nowIso()).run();

      const createdAcc = {
        id, provider, label: body.label, role_template: roleTemplate,
        local_tool: localTool, trigger_url: triggerUrl, link_mode: linkMode,
        owner_name: ownerName, scope_status: scopeStatus,
        scope_samples_json: JSON.stringify(scopeSamples), approved_scope_json: "[]", scope_approved_at: ""
      };
      const { setup_prompt, listener_script } = buildSetupPrompt(url.origin, createdAcc);
      // api_key (the token) is returned ONCE, in its own field, for the
      // owner's separate copy box. It is never inside setup_prompt.
      return json({ id, provider, local_tool: localTool, fallback_agent_id: fallbackId, api_key: rawKey, setup_prompt, listener_script, connection_test: publicConnectionTest(null), ...publicAccountScope(createdAcc), ...buildRolePrompt(url.origin, createdAcc, roleTemplate) });
    }
    // Re-copy the laptop Listener script (token placeholder only — the
    // real token is shown once, in its own box, at creation/regeneration)
    const listenerMatch = path.match(/^\/api\/accounts\/agents\/([a-zA-Z0-9_-]+)\/listener$/);
    if (method === "GET" && listenerMatch) {
      const acc = await env.DB.prepare("SELECT * FROM agent_accounts WHERE id = ?").bind(listenerMatch[1]).first();
      if (!acc) return json({ error: "account_not_found" }, 404);
      if (acc.provider !== "local_cli") return json({ error: "الحساب ده مش وكيل محلي" }, 400);
      return json({
        listener_script: buildLocalListener({
          origin: url.origin, accountId: acc.id, apiKey: TOKEN_PLACEHOLDER,
          tool: acc.local_tool || "codex", label: acc.label, rolePrompt: acc.custom_prompt || "",
          linkMode: acc.link_mode, scopeText: scopePromptText(acc)
        })
      });
    }
    // Assign or change the account job at any time; returns the new job's
    // ready-to-copy prompt. "" removes the job (back to no-job state).
    const roleMatch = path.match(/^\/api\/accounts\/agents\/([a-zA-Z0-9_-]+)\/role$/);
    if (method === "PATCH" && roleMatch) {
      const acc = await env.DB.prepare("SELECT * FROM agent_accounts WHERE id = ?").bind(roleMatch[1]).first();
      if (!acc) return json({ error: "account_not_found" }, 404);
      const b = await req.json().catch(() => ({}));
      const roleTemplate = normalizeRoleTemplate(b.role_template);
      if (roleTemplate && !ROLE_PROMPTS.some(p => p.id === roleTemplate)) {
        return json({ error: "الوظيفة دي مش موجودة في قائمة التخصصات" }, 400);
      }
      const pr = (ROLE_PROMPTS.find(p => p.id === roleTemplate) || {}).prompt || "";
      const scopeSamples = scopeSamplesForRole(roleTemplate);
      const scopeStatus = normalizeLinkMode(acc.link_mode) === "notify_only" ? "notify_only" : "pending_samples";
      await env.DB.prepare("UPDATE agent_accounts SET role_template = ?, custom_prompt = ?, scope_status = ?, scope_samples_json = ?, approved_scope_json = '[]', scope_approved_at = '' WHERE id = ?")
        .bind(roleTemplate, pr, scopeStatus, JSON.stringify(scopeSamples), roleMatch[1]).run();
      const updatedAcc = { ...acc, role_template: roleTemplate, scope_status: scopeStatus, scope_samples_json: JSON.stringify(scopeSamples), approved_scope_json: "[]", scope_approved_at: "" };
      const setup = buildSetupPrompt(url.origin, updatedAcc);
      // Changing the job never sends a test by itself; cancel any stale
      // unfinished manual-test batch from the old job. Ahmad can send a
      // fresh one himself from the card button whenever he wants.
      await env.DB.prepare("UPDATE tasks SET status = 'failed', result_md = 'اتلغى عشان الوظيفة اتغيرت', lease_until = '', updated_at = ? WHERE assigned_to = ? AND COALESCE(pipeline_stage,'') IN ('connection_test','scope_sample','permission_test_delegate') AND status IN ('pending','in_progress')")
        .bind(nowIso(), acc.id).run().catch(() => {});
      const ct = publicConnectionTest(await getConnectionTest(env, "agent", acc.id));
      const scopeTest = (await loadScopeSampleTests(env, acc.id)).get(acc.id) || null;
      return json({ ok: true, id: roleMatch[1], setup_prompt: setup.setup_prompt, listener_script: setup.listener_script, connection_test: ct, ...buildRolePrompt(url.origin, { ...updatedAcc, _scope_test: scopeTest }, roleTemplate) });
    }
    const rolePromptMatch = path.match(/^\/api\/accounts\/agents\/([a-zA-Z0-9_-]+)\/role-prompt$/);
    if (method === "GET" && rolePromptMatch) {
      const acc = await env.DB.prepare("SELECT * FROM agent_accounts WHERE id = ?").bind(rolePromptMatch[1]).first();
      if (!acc) return json({ error: "account_not_found" }, 404);
      return json({ ok: true, id: acc.id, ...buildRolePrompt(url.origin, acc, acc.role_template || "") });
    }
    // Permission samples: Ahmad reviews one small example per job / group
    // role to see which actions need approval. Saved approved types are
    // a reference for sensitive actions, never a whitelist for work.
    const scopeMatch = path.match(/^\/api\/accounts\/agents\/([a-zA-Z0-9_-]+)\/scope$/);
    if (method === "GET" && scopeMatch) {
      const acc = await env.DB.prepare("SELECT * FROM agent_accounts WHERE id = ?").bind(scopeMatch[1]).first();
      if (!acc) return json({ error: "account_not_found" }, 404);
      const scopeTest = (await loadScopeSampleTests(env, acc.id)).get(acc.id) || null;
      return json({ ok: true, id: acc.id, label: acc.label, role_template: acc.role_template || "", connection_test: publicConnectionTest(await getConnectionTest(env, "agent", acc.id)), ...publicAccountScope({ ...acc, _scope_test: scopeTest }) });
    }
    const scopeApproveMatch = path.match(/^\/api\/accounts\/agents\/([a-zA-Z0-9_-]+)\/scope\/approve$/);
    if (method === "POST" && scopeApproveMatch) {
      const acc = await env.DB.prepare("SELECT * FROM agent_accounts WHERE id = ?").bind(scopeApproveMatch[1]).first();
      if (!acc) return json({ error: "account_not_found" }, 404);
      const b = await req.json().catch(() => ({}));
      const samples = scopeSamplesForRole(acc.role_template || "");
      const validIds = new Set(samples.map(sample => sample.id));
      const requested = Array.isArray(b.approved_types) ? b.approved_types.map(String) : [];
      const scopeTest = (await loadScopeSampleTests(env, acc.id)).get(acc.id) || null;
      if (!scopeTest?.total) {
        return json({ error: "لسه مفيش عينات مبعوتة؛ دوس «🧪 اختبر الاتصال» في كارت الحساب بنفسك لو عايز تبعتها، وبعد ما نتائجها ترجع وافق من هنا" }, 409);
      }
      const doneTypes = new Set((scopeTest.samples || []).filter(item => item.status === "done").map(item => item.sample_id));
      const approvedTypes = [...new Set(["general:connection_test", ...requested])].filter(id => validIds.has(id));
      const notReturned = approvedTypes.filter(id => id !== "general:connection_test" && !doneTypes.has(id));
      if (notReturned.length) {
        return json({ error: "في عينات مختارة لسه ما رجعتش بنتيجة ناجحة من اختبار الربط؛ وافق بس على اللي رجع، أو استنى/أعد الاختبار" }, 409);
      }
      if (approvedTypes.length < 2) {
        return json({ error: "اختار عينة واحدة على الأقل رجعت بنجاح غير اختبار الربط، أو خلّي الحساب تنبيه فقط" }, 400);
      }
      const ownerName = b.owner_name !== undefined ? String(b.owner_name || "").trim().slice(0, 80) : String(acc.owner_name || "");
      const approvedAt = nowIso();
      await env.DB.prepare("UPDATE agent_accounts SET link_mode = 'execute_scope', owner_name = ?, scope_status = 'approved', scope_samples_json = ?, approved_scope_json = ?, scope_approved_at = ? WHERE id = ?")
        .bind(ownerName, JSON.stringify(samples), JSON.stringify(approvedTypes), approvedAt, acc.id).run();
      await env.DB.prepare("UPDATE tasks SET status = 'failed', result_md = 'اتلغت بعد اعتماد النطاق من البرنامج', lease_until = '', updated_at = ? WHERE assigned_to = ? AND COALESCE(pipeline_stage,'') = 'scope_sample' AND status = 'pending'")
        .bind(nowIso(), acc.id).run().catch(() => {});
      const updatedAcc = { ...acc, link_mode: "execute_scope", owner_name: ownerName, scope_status: "approved", scope_samples_json: JSON.stringify(samples), approved_scope_json: JSON.stringify(approvedTypes), scope_approved_at: approvedAt };
      const setup = buildSetupPrompt(url.origin, updatedAcc);
      const latestScopeTest = (await loadScopeSampleTests(env, acc.id)).get(acc.id) || scopeTest;
      return json({ ok: true, id: acc.id, setup_prompt: setup.setup_prompt, listener_script: setup.listener_script, ...publicAccountScope({ ...updatedAcc, _scope_test: latestScopeTest }), ...buildRolePrompt(url.origin, { ...updatedAcc, _scope_test: latestScopeTest }, acc.role_template || "") });
    }
    const linkModeMatch = path.match(/^\/api\/accounts\/agents\/([a-zA-Z0-9_-]+)\/link-mode$/);
    if (method === "PATCH" && linkModeMatch) {
      const acc = await env.DB.prepare("SELECT * FROM agent_accounts WHERE id = ?").bind(linkModeMatch[1]).first();
      if (!acc) return json({ error: "account_not_found" }, 404);
      const b = await req.json().catch(() => ({}));
      if (!LINK_MODES.includes(String(b.link_mode || ""))) return json({ error: "وضع الربط لازم يكون execute_scope أو notify_only" }, 400);
      const linkMode = normalizeLinkMode(b.link_mode);
      const ownerName = b.owner_name !== undefined ? String(b.owner_name || "").trim().slice(0, 80) : String(acc.owner_name || "");
      const samples = scopeSamplesForRole(acc.role_template || "");
      const approvedTypes = parseJsonArray(acc.approved_scope_json).map(String).filter(id => samples.some(sample => sample.id === id));
      const scopeStatus = linkMode === "notify_only" ? "notify_only" : (approvedTypes.length ? "approved" : "pending_samples");
      await env.DB.prepare("UPDATE agent_accounts SET link_mode = ?, owner_name = ?, scope_status = ?, scope_samples_json = ? WHERE id = ?")
        .bind(linkMode, ownerName, scopeStatus, JSON.stringify(samples), acc.id).run();
      if (linkMode === "notify_only") {
        await env.DB.prepare("UPDATE tasks SET status = 'failed', result_md = 'اتلغى عشان الحساب بقى تنبيه فقط', lease_until = '', updated_at = ? WHERE assigned_to = ? AND COALESCE(pipeline_stage,'') IN ('connection_test','scope_sample','permission_test_delegate') AND status IN ('pending','in_progress')")
          .bind(nowIso(), acc.id).run().catch(() => {});
      }
      const updatedAcc = { ...acc, link_mode: linkMode, owner_name: ownerName, scope_status: scopeStatus, scope_samples_json: JSON.stringify(samples) };
      const setup = buildSetupPrompt(url.origin, updatedAcc);
      // Switching back to execute never sends a test by itself either.
      const ct = publicConnectionTest(await getConnectionTest(env, "agent", acc.id));
      const scopeTest = (await loadScopeSampleTests(env, acc.id)).get(acc.id) || null;
      return json({ ok: true, id: acc.id, setup_prompt: setup.setup_prompt, listener_script: setup.listener_script, connection_test: ct, ...publicAccountScope({ ...updatedAcc, _scope_test: scopeTest }), ...buildRolePrompt(url.origin, { ...updatedAcc, _scope_test: scopeTest }, acc.role_template || "") });
    }
    const fallbackMatch = path.match(/^\/api\/accounts\/agents\/([a-zA-Z0-9_-]+)\/fallback$/);
    if (method === "PATCH" && fallbackMatch) {
      const acc = await env.DB.prepare("SELECT id FROM agent_accounts WHERE id = ?").bind(fallbackMatch[1]).first();
      if (!acc) return json({ error: "account_not_found" }, 404);
      const b = await req.json().catch(() => ({}));
      const fbId = String(b.fallback_agent_id || "").trim();
      if (fbId === fallbackMatch[1]) return json({ error: "الوكيل الاحتياطي ما ينفعش يكون نفس الحساب" }, 400);
      if (fbId) {
        const fb = await env.DB.prepare("SELECT id FROM agent_accounts WHERE id = ?").bind(fbId).first();
        if (!fb) return json({ error: "الوكيل الاحتياطي (fallback_agent_id) مش موجود" }, 400);
      }
      await env.DB.prepare("UPDATE agent_accounts SET fallback_agent_id = ? WHERE id = ?").bind(fbId, fallbackMatch[1]).run();
      return json({ ok: true, id: fallbackMatch[1], fallback_agent_id: fbId });
    }
    // Regenerate the account token: the old one stops working at once,
    // the new one is shown once in its own field (never in a prompt),
    // and the link status goes back to waiting for the new token.
    const regenMatch = path.match(/^\/api\/accounts\/agents\/([a-zA-Z0-9_-]+)\/regenerate-token$/);
    if (method === "POST" && regenMatch) {
      const acc = await env.DB.prepare("SELECT * FROM agent_accounts WHERE id = ?").bind(regenMatch[1]).first();
      if (!acc) return json({ error: "account_not_found" }, 404);
      const rawKey = `msh_${crypto.randomUUID().replace(/-/g, "")}`;
      const hash = await sha256(rawKey);
      await env.DB.prepare("UPDATE agent_accounts SET api_key_hash = ?, last_ping_at = '', last_seen = '' WHERE id = ?")
        .bind(hash, acc.id).run();
      // Cancel any pending test task (it belonged to the old token) and
      // reset the card to waiting for the first contact with the new
      // token, which only marks it connected — no automatic test.
      await env.DB.prepare(`UPDATE tasks SET ${CLEAR_STALL_SQL} WHERE assigned_to = ?`).bind(acc.id).run().catch(() => {});
      await env.DB.prepare("UPDATE tasks SET status = 'failed', result_md = 'اتلغى عشان اتولد توكن جديد', lease_until = '', updated_at = ? WHERE assigned_to = ? AND COALESCE(pipeline_stage,'') IN ('connection_test','scope_sample','permission_test_delegate') AND status IN ('pending','in_progress')")
        .bind(nowIso(), acc.id).run().catch(() => {});
      let ct = publicConnectionTest(null);
      try {
        ct = await saveConnectionTest(env, "agent", acc.id, "waiting", { detail: REGEN_WAIT_DETAIL, sentAt: "", doneAt: "" });
      } catch { /* display-only */ }
      const { setup_prompt, listener_script } = buildSetupPrompt(url.origin, acc);
      return json({ ok: true, id: acc.id, api_key: rawKey, setup_prompt, listener_script, connection_test: ct });
    }
    const delAgentMatch = path.match(/^\/api\/accounts\/agents\/([a-zA-Z0-9_-]+)$/);
    if (method === "DELETE" && delAgentMatch) {
      const acc = await env.DB.prepare("SELECT id FROM agent_accounts WHERE id = ?").bind(delAgentMatch[1]).first();
      if (!acc) return json({ error: "account_not_found" }, 404);
      await deleteAccountEverywhere(env, "agent", delAgentMatch[1]);
      await env.DB.prepare("DELETE FROM agent_accounts WHERE id = ?").bind(delAgentMatch[1]).run();
      return json({ ok: true });
    }

    // Multi-Gemini Keys CRUD
    if (method === "GET" && path === "/api/accounts/gemini") {
      const { results } = await env.DB.prepare("SELECT id, label, capabilities_json, model_map_json, status, last_error, requests_today, est_tokens_today, last_reset_date, created_at FROM gemini_keys ORDER BY created_at DESC").all();
      const memberships = await loadMemberships(env);
      const tests = await loadConnectionTests(env, "gemini");
      // Keys linked before this feature: test once, automatically.
      for (const k of (results || [])) {
        if (!tests.has(k.id) && (k.status || "active") === "active") {
          const full = await env.DB.prepare("SELECT * FROM gemini_keys WHERE id = ?").bind(k.id).first().catch(() => null);
          if (full?.api_key) tests.set(k.id, await startGeminiConnectionTest(env, full, ctx, false));
        }
      }
      return json({ keys: (results || []).map(k => ({ ...k, groups: memberships("gemini", k.id), connection_test: tests.get(k.id) || publicConnectionTest(null) })) });
    }
    if (method === "POST" && path === "/api/accounts/gemini") {
      const body = await req.json();
      const id = uid("gem");
      await env.DB.prepare("INSERT INTO gemini_keys (id, label, api_key, capabilities_json, created_at) VALUES (?,?,?,?,?)")
        .bind(id, body.label, body.api_key, JSON.stringify(body.capabilities || ["voice", "advisor", "vision"]), nowIso()).run();
      const createdKey = await env.DB.prepare("SELECT * FROM gemini_keys WHERE id = ?").bind(id).first();
      const ct = createdKey ? await startGeminiConnectionTest(env, createdKey, ctx, false) : publicConnectionTest(null);
      return json({ id, connection_test: ct });
    }


    // Update a Gemini key (e.g. paste the real key + activate after a
    // backup import created it keyless/inactive). Key never returned.
    const geminiPatchMatch = path.match(/^\/api\/accounts\/gemini\/([a-zA-Z0-9_-]+)$/);
    if (method === "PATCH" && geminiPatchMatch) {
      const row = await env.DB.prepare("SELECT * FROM gemini_keys WHERE id = ?").bind(geminiPatchMatch[1]).first();
      if (!row) return json({ error: "key_not_found" }, 404);
      const b = await req.json().catch(() => ({}));
      const label = b.label !== undefined ? String(b.label) : row.label;
      const apiKey = b.api_key !== undefined ? String(b.api_key) : row.api_key;
      const status = ["active", "inactive"].includes(b.status) ? b.status : row.status;
      const caps = b.capabilities !== undefined
        ? JSON.stringify(Array.isArray(b.capabilities) ? b.capabilities : [])
        : (b.capabilities_json !== undefined ? String(b.capabilities_json) : row.capabilities_json);
      const modelMap = b.model_map !== undefined
        ? JSON.stringify(b.model_map || {})
        : (b.model_map_json !== undefined ? String(b.model_map_json) : row.model_map_json);
      await env.DB.prepare("UPDATE gemini_keys SET label=?, api_key=?, status=?, capabilities_json=?, model_map_json=? WHERE id=?")
        .bind(label, apiKey, status, caps, modelMap, row.id).run();
      const updated = await env.DB.prepare("SELECT id, label, capabilities_json, model_map_json, status, last_error, requests_today, est_tokens_today, last_reset_date, created_at FROM gemini_keys WHERE id = ?").bind(row.id).first();
      let ct = publicConnectionTest(await getConnectionTest(env, "gemini", row.id));
      if (status === "active" && apiKey && (b.api_key !== undefined || row.status !== "active")) {
        const full = await env.DB.prepare("SELECT * FROM gemini_keys WHERE id = ?").bind(row.id).first();
        if (full) ct = await startGeminiConnectionTest(env, full, ctx, false);
      }
      return json({ ok: true, key: { ...updated, connection_test: ct } });
    }

    const delGeminiMatch = path.match(/^\/api\/accounts\/gemini\/([a-zA-Z0-9_-]+)$/);
    if (method === "DELETE" && delGeminiMatch) {
      const row = await env.DB.prepare("SELECT id FROM gemini_keys WHERE id = ?").bind(delGeminiMatch[1]).first();
      if (!row) return json({ error: "key_not_found" }, 404);
      await deleteAccountEverywhere(env, "gemini", delGeminiMatch[1]);
      await env.DB.prepare("DELETE FROM gemini_keys WHERE id = ?").bind(delGeminiMatch[1]).run();
      return json({ ok: true });
    }

    // OpenAI-compatible providers CRUD (api_key is never returned)
    if (method === "GET" && path === "/api/accounts/providers") {
      const { results } = await env.DB.prepare("SELECT * FROM openai_providers ORDER BY created_at DESC").all();
      const memberships = await loadMemberships(env);
      const tests = await loadConnectionTests(env, "provider");
      // Self-heal a Workers AI row saved with a retired model: move the
      // stored model to the active default and re-test by itself, so the
      // owner never has to re-add the provider.
      for (const prov of (results || [])) {
        if (isWorkersAi(prov.preset) && WORKERS_AI_RETIRED_MODELS.has(String(prov.model_name || "").trim())) {
          await env.DB.prepare("UPDATE openai_providers SET model_name = ? WHERE id = ?")
            .bind(WORKERS_AI_DEFAULT_MODEL, prov.id).run().catch(() => {});
          prov.model_name = WORKERS_AI_DEFAULT_MODEL;
          if ((prov.status || "active") === "active" &&
              ["failed", "no_reply", "waiting"].includes((tests.get(prov.id) || {}).status || "waiting")) {
            tests.set(prov.id, await startProviderConnectionTest(env, prov, ctx, false));
          }
        }
      }
      // Providers linked before this feature: test once, automatically.
      for (const prov of (results || [])) {
        if (!tests.has(prov.id) && (prov.status || "active") === "active") {
          tests.set(prov.id, await startProviderConnectionTest(env, prov, ctx, false));
        }
      }
      return json({ providers: (results || []).map(p => providerPublic(p, memberships("openai", p.id), tests.get(p.id) || publicConnectionTest(null))) });
    }
    if (method === "POST" && path === "/api/accounts/providers") {
      const b = await req.json().catch(() => ({}));
      if (!String(b.label || "").trim()) return json({ error: "اكتب اسم المزود" }, 400);
      const preset = normPreset(b.preset);
      const presetDefaults = OPENAI_PRESETS[preset] || {};
      // Workers AI runs on the free env.AI binding: no base_url, no key.
      const baseUrl = isWorkersAi(preset) ? "" : (String(b.base_url || "").trim() || presetDefaults.base_url || "");
      const apiKey = isWorkersAi(preset) ? "" : String(b.api_key || "");
      let modelName = String(b.model_name || "").trim() || presetDefaults.model_name || "";
      if (isWorkersAi(preset) && WORKERS_AI_RETIRED_MODELS.has(modelName)) modelName = WORKERS_AI_DEFAULT_MODEL;
      const caps = Array.isArray(b.capabilities) ? b.capabilities
        : (typeof b.capabilities === "string" && b.capabilities ? [b.capabilities] : ["advisor", "leader"]);
      const id = uid("oai");
      await env.DB.prepare("INSERT INTO openai_providers (id, label, preset, base_url, api_key, model_name, capabilities_json, status, created_at) VALUES (?,?,?,?,?,?,?,?,?)")
        .bind(id, String(b.label).trim(), preset, baseUrl, apiKey, modelName,
          JSON.stringify(caps), b.status === "inactive" ? "inactive" : "active", nowIso()).run();
      const row = await env.DB.prepare("SELECT * FROM openai_providers WHERE id = ?").bind(id).first();
      const ct = row && (row.status || "active") === "active"
        ? await startProviderConnectionTest(env, row, ctx, false) : publicConnectionTest(null);
      return json({ id, provider: providerPublic(row, [], ct), connection_test: ct });
    }
    const providerMatch = path.match(/^\/api\/accounts\/providers\/([a-zA-Z0-9_-]+)$/);
    if (method === "PATCH" && providerMatch) {
      const row = await env.DB.prepare("SELECT * FROM openai_providers WHERE id = ?").bind(providerMatch[1]).first();
      if (!row) return json({ error: "provider_not_found" }, 404);
      const b = await req.json().catch(() => ({}));
      const preset = normPreset(b.preset !== undefined ? b.preset : (row.preset || ""));
      const presetDefaults = OPENAI_PRESETS[preset] || {};
      const label = b.label !== undefined ? String(b.label) : row.label;
      const baseUrl = isWorkersAi(preset) ? "" : ((b.base_url !== undefined ? String(b.base_url).trim() : (row.base_url || "")) || presetDefaults.base_url || "");
      let modelName = (b.model_name !== undefined ? String(b.model_name).trim() : (row.model_name || "")) || presetDefaults.model_name || "";
      if (isWorkersAi(preset) && WORKERS_AI_RETIRED_MODELS.has(modelName)) modelName = WORKERS_AI_DEFAULT_MODEL;
      const apiKey = isWorkersAi(preset) ? "" : (b.api_key !== undefined ? String(b.api_key) : row.api_key);
      const status = ["active", "inactive"].includes(b.status) ? b.status : (row.status || "active");
      const capsJson = b.capabilities !== undefined
        ? JSON.stringify(Array.isArray(b.capabilities) ? b.capabilities : [])
        : (b.capabilities_json !== undefined ? String(b.capabilities_json) : (row.capabilities_json || "[]"));
      await env.DB.prepare("UPDATE openai_providers SET label=?, preset=?, base_url=?, api_key=?, model_name=?, capabilities_json=?, status=? WHERE id=?")
        .bind(label, preset, baseUrl, apiKey, modelName, capsJson, status, row.id).run();
      const updated = await env.DB.prepare("SELECT * FROM openai_providers WHERE id = ?").bind(row.id).first();
      let ct = publicConnectionTest(await getConnectionTest(env, "provider", row.id));
      if (status === "active" && (b.api_key !== undefined || row.status !== "active" ||
          (isWorkersAi(preset) && !isWorkersAi(row.preset)))) {
        ct = await startProviderConnectionTest(env, updated, ctx, false);
      }
      return json({ ok: true, provider: providerPublic(updated, [], ct) });
    }
    if (method === "DELETE" && providerMatch) {
      const row = await env.DB.prepare("SELECT id FROM openai_providers WHERE id = ?").bind(providerMatch[1]).first();
      if (!row) return json({ error: "provider_not_found" }, 404);
      await deleteAccountEverywhere(env, "provider", providerMatch[1]);
      await env.DB.prepare("DELETE FROM openai_providers WHERE id = ?").bind(providerMatch[1]).run();
      return json({ ok: true });
    }

    // Groups CRUD. Jobs are assigned inside the group: every member put
    // in as leader / advisor / worker-with-a-job immediately gets that
    // role/job prompt as a marked system task and must reply with a
    // receipt mark (group_role_acks: waiting -> acked). Changing a
    // member's role/job re-sends the new prompt; removing a member sends
    // the "back to no job in this group" prompt. Unchanged members are
    // never re-sent.
        // Ed25519 Signing Keys Management (Owner Device Public Key + Hub Delegation Public Key)
    if (method === "GET" && path === "/api/signing/keys") {
      const keys = await getPublicSigningKeys(env);
      return json(keys, 200, { "Cache-Control": "no-store" });
    }
    if (method === "POST" && path === "/api/signing/owner-key") {
      await ensureSigningSchema(env);
      const b = await req.json().catch(() => ({}));
      const pem = String(b.public_key_pem || "").trim();
      if (!pem.includes("BEGIN PUBLIC KEY") || !pem.includes("END PUBLIC KEY")) {
        return json({ error: "صيغة المفتاح العام غير صالحة (مطلوب SPKI PEM)" }, 400);
      }
      const key_id = String(b.key_id || ("owner_" + (await sha256(pem)).slice(0, 12)));
      const created_at = nowIso();
      await env.DB.prepare(
        "INSERT OR REPLACE INTO signing_keys (role, key_id, public_key_pem, private_key_pkcs8_b64, created_at) VALUES ('owner_device', ?, ?, '', ?)"
      ).bind(key_id, pem, created_at).run();
      const keys = await getPublicSigningKeys(env);
      return json({ ok: true, ...keys });
    }

    if (method === "GET" && path === "/api/groups") {
      await ensureGroupRoleSchema(env);
      const { results: groups } = await env.DB.prepare("SELECT * FROM groups ORDER BY created_at DESC").all();
      return json({ groups: await enrichGroups(env, groups || []) });
    }
    if (method === "POST" && path === "/api/groups") {
      await ensureGroupRoleSchema(env);
      const b = await req.json();
      if (!String(b.name || "").trim()) return json({ error: "اكتب اسم الجروب" }, 400);
      const leader = normalizeRosterEntry("leader", b.leader_type || "muse", b.leader_id, b.leader_job, "");
      if (!leader || leader.error) return json({ error: leader?.error || "اختر القائد" }, 400);
      const advisor = b.advisor_id ? normalizeRosterEntry("advisor", b.advisor_type, b.advisor_id, b.advisor_job, "") : null;
      if (advisor?.error) return json({ error: advisor.error }, 400);
      const workers = [];
      for (const m of (b.members || [])) {
        const entry = normalizeRosterEntry("worker", m.member_type, m.member_id, m.job_template ?? m.job, m.role_label);
        if (!entry || entry.error) return json({ error: entry?.error || "عضو غير صالح في التشكيلة" }, 400);
        if (entry.member_id === leader.member_id || entry.member_id === advisor?.member_id) continue;
        if (!workers.some(w => w.member_id === entry.member_id)) workers.push(entry);
      }
      for (const entry of [leader, advisor, ...workers].filter(Boolean)) {
        if (!(await memberLabel(env, entry.member_type, entry.member_id))) {
          return json({ error: `العضو ${entry.member_id} مش موجود` }, 400);
        }
      }
      const gid = uid("grp");
      const pipelineMode = (b.pipeline_mode === true || Number(b.pipeline_mode) === 1) ? 1 : 0;
      const maxAutoLoops = normMaxLoops(b.max_auto_loops, 2);
      const group = { id: gid, name: String(b.name).trim(), category: b.category || "coding" };
      await env.DB.prepare("INSERT INTO groups (id, name, category, leader_type, leader_id, advisor_type, advisor_id, leader_job, advisor_job, pipeline_mode, max_auto_loops, created_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)")
        .bind(gid, group.name, group.category, leader.member_type, leader.member_id,
          advisor?.member_type || "", advisor?.member_id || "", leader.job_template, advisor?.job_template || "",
          pipelineMode, maxAutoLoops, nowIso()).run();
      for (const entry of workers) {
        const found = await memberLabel(env, entry.member_type, entry.member_id);
        await env.DB.prepare("INSERT INTO group_members (id, group_id, member_type, member_id, role_label, role_prompt, job_template) VALUES (?,?,?,?,?,?,?)")
          .bind(uid("mem"), gid, entry.member_type, entry.member_id, entry.role_label || found?.label || entry.member_id, "", entry.job_template).run();
      }
      const role_acks = [];
      const newRoster = [leader, advisor, ...workers].filter(Boolean);
      for (const entry of newRoster) {
        const ack = await sendRoleAck(env, ctx, url.origin, group, entry, newRoster).catch(() => null);
        if (ack) role_acks.push(ack);
      }
      const created = await env.DB.prepare("SELECT * FROM groups WHERE id = ?").bind(gid).first();
      const [enriched] = await enrichGroups(env, [created]);
      return json({ id: gid, group: enriched, role_acks });
    }
    // Edit a group's formation from inside the group: full roster replace.
    // Diff vs current roster decides who gets a prompt: added members and
    // role/job changes get the new role/job prompt; removed members get
    // the back-to-no-job prompt; unchanged members get nothing.
    // Delete a group and all its messages, tasks, members, threads, blueprints, scheduled tasks, and role acks
    const deleteGroupMatch = path.match(/^\/api\/groups\/([a-zA-Z0-9_-]+)$/);
    if (method === "DELETE" && deleteGroupMatch) {
      const gid = deleteGroupMatch[1];
      const group = await env.DB.prepare("SELECT id, name FROM groups WHERE id = ?").bind(gid).first();
      if (!group) return json({ error: "الجروب غير موجود" }, 404);
      const cleanupTables = [
        "DELETE FROM messages WHERE group_id = ?",
        "DELETE FROM tasks WHERE group_id = ?",
        "DELETE FROM group_members WHERE group_id = ?",
        "DELETE FROM blueprints WHERE group_id = ?",
        "DELETE FROM threads WHERE group_id = ?",
        "DELETE FROM scheduled_tasks WHERE group_id = ?",
        "DELETE FROM group_role_acks WHERE group_id = ?"
      ];
      for (const sql of cleanupTables) {
        try {
          await env.DB.prepare(sql).bind(gid).run();
        } catch (_) {}
      }
      await env.DB.prepare("DELETE FROM groups WHERE id = ?").bind(gid).run();
      return json({ ok: true, deleted_group_id: gid, name: group.name });
    }

    const membersMatch = path.match(/^\/api\/groups\/([a-zA-Z0-9_-]+)\/members$/);
    if (method === "PATCH" && membersMatch) {
      await ensureGroupRoleSchema(env);
      const gid = membersMatch[1];
      const group = await env.DB.prepare("SELECT * FROM groups WHERE id = ?").bind(gid).first();
      if (!group) return json({ error: "group_not_found" }, 404);
      const b = await req.json().catch(() => ({}));
      const leader = normalizeRosterEntry("leader", b.leader_type || group.leader_type, b.leader_id ?? group.leader_id, b.leader_job ?? group.leader_job, "");
      if (!leader || leader.error) return json({ error: leader?.error || "اختر القائد" }, 400);
      const advisorId = b.advisor_id !== undefined ? b.advisor_id : group.advisor_id;
      const advisor = advisorId ? normalizeRosterEntry("advisor", b.advisor_type || group.advisor_type, advisorId, b.advisor_job ?? group.advisor_job, "") : null;
      if (advisor?.error) return json({ error: advisor.error }, 400);
      const workers = [];
      for (const m of (b.members || [])) {
        const entry = normalizeRosterEntry("worker", m.member_type, m.member_id, m.job_template ?? m.job, m.role_label);
        if (!entry || entry.error) return json({ error: entry?.error || "عضو غير صالح في التشكيلة" }, 400);
        if (entry.member_id === leader.member_id || entry.member_id === advisor?.member_id) continue;
        if (!workers.some(w => w.member_id === entry.member_id)) workers.push(entry);
      }
      const newRoster = [leader, advisor, ...workers].filter(Boolean);
      for (const entry of newRoster) {
        if (!(await memberLabel(env, entry.member_type, entry.member_id))) {
          return json({ error: `العضو ${entry.member_id} مش موجود` }, 400);
        }
      }
      const { results: oldMembers } = await env.DB.prepare("SELECT * FROM group_members WHERE group_id = ?").bind(gid).all();
      const oldRoster = rosterOfGroup(group, oldMembers || []);
      const keyOf = (e) => `${e.member_id}|${e.group_role}|${e.job_template || ""}`;
      const oldById = new Map(oldRoster.map(e => [e.member_id, e]));
      const newById = new Map(newRoster.map(e => [e.member_id, e]));
      const name = String(b.name || group.name).trim() || group.name;
      await env.DB.prepare("UPDATE groups SET name = ?, leader_type = ?, leader_id = ?, advisor_type = ?, advisor_id = ?, leader_job = ?, advisor_job = ? WHERE id = ?")
        .bind(name, leader.member_type, leader.member_id, advisor?.member_type || "", advisor?.member_id || "",
          leader.job_template, advisor?.job_template || "", gid).run();
      await env.DB.prepare("DELETE FROM group_members WHERE group_id = ?").bind(gid).run();
      for (const entry of workers) {
        const found = await memberLabel(env, entry.member_type, entry.member_id);
        await env.DB.prepare("INSERT INTO group_members (id, group_id, member_type, member_id, role_label, role_prompt, job_template) VALUES (?,?,?,?,?,?,?)")
          .bind(uid("mem"), gid, entry.member_type, entry.member_id, entry.role_label || found?.label || entry.member_id, "", entry.job_template).run();
      }
      const updatedGroup = { ...group, name };
      const role_acks = [];
      const sentTo = new Set();
      for (const entry of newRoster) {
        const prev = oldById.get(entry.member_id);
        if (!prev || keyOf(prev) !== keyOf(entry)) {
          const ack = await sendRoleAck(env, ctx, url.origin, updatedGroup, entry, newRoster).catch(() => null);
          if (ack) { role_acks.push(ack); sentTo.add(entry.member_id); }
        }
      }
      for (const prev of oldRoster) {
        if (!newById.has(prev.member_id)) {
          const ack = await sendRoleAck(env, ctx, url.origin, updatedGroup,
            { member_type: prev.member_type, member_id: prev.member_id, group_role: "removed", job_template: "" }).catch(() => null);
          if (ack) role_acks.push(ack);
        }
      }
      // Formation changed (member added/removed or a job changed): the
      // leader (and advisor if present) must know the new formation.
      // Whoever already got a fresh prompt above already has it inside;
      // the rest get a roster-update prompt with the same receipt mark.
      const oldKeys = new Set(oldRoster.map(keyOf));
      const rosterChanged = oldRoster.length !== newRoster.length || newRoster.some(e => !oldKeys.has(keyOf(e)));
      if (rosterChanged) {
        for (const entry of newRoster) {
          if ((entry.group_role === "leader" || entry.group_role === "advisor") && !sentTo.has(entry.member_id)) {
            const ack = await sendRoleAck(env, ctx, url.origin, updatedGroup,
              { ...entry, roster_update: true }, newRoster).catch(() => null);
            if (ack) role_acks.push(ack);
          }
        }
      }
      const fresh = await env.DB.prepare("SELECT * FROM groups WHERE id = ?").bind(gid).first();
      const [enriched] = await enrichGroups(env, [fresh]);
      return json({ ok: true, id: gid, group: enriched, role_acks });
    }


    // Auto-Fix Pipeline toggle
    const pipelineMatch = path.match(/^\/api\/groups\/([a-zA-Z0-9_-]+)\/pipeline$/);
    if (method === "PATCH" && pipelineMatch) {
      const group = await env.DB.prepare("SELECT * FROM groups WHERE id = ?").bind(pipelineMatch[1]).first();
      if (!group) return json({ error: "group_not_found" }, 404);
      const b = await req.json().catch(() => ({}));
      const enabled = (b.enabled === undefined && b.pipeline_mode === undefined)
        ? Number(group.pipeline_mode || 0)
        : ((b.enabled === true || Number(b.enabled) === 1 || Number(b.pipeline_mode) === 1) ? 1 : 0);
      let maxAutoLoops = normMaxLoops(group.max_auto_loops, 2);
      if (b.max_auto_loops !== undefined) {
        const n = Number(b.max_auto_loops);
        if (!Number.isInteger(n) || n < 1 || n > 5) return json({ error: "max_auto_loops لازم يكون رقم صحيح من 1 لحد 5" }, 400);
        maxAutoLoops = n;
      }
      await env.DB.prepare("UPDATE groups SET pipeline_mode = ?, max_auto_loops = ? WHERE id = ?").bind(enabled, maxAutoLoops, pipelineMatch[1]).run();
      return json({ ok: true, id: pipelineMatch[1], pipeline_mode: enabled, max_auto_loops: maxAutoLoops });
    }

    // Conversation threads inside a group
    const threadsMatch = path.match(/^\/api\/groups\/([a-zA-Z0-9_-]+)\/threads$/);
    if (method === "GET" && threadsMatch) {
      const group = await env.DB.prepare("SELECT id FROM groups WHERE id = ?").bind(threadsMatch[1]).first();
      if (!group) return json({ error: "group_not_found" }, 404);
      const { results } = await env.DB.prepare("SELECT * FROM threads WHERE group_id = ? ORDER BY created_at ASC").bind(threadsMatch[1]).all();
      return json({ threads: results || [] });
    }
    if (method === "POST" && threadsMatch) {
      const group = await env.DB.prepare("SELECT id FROM groups WHERE id = ?").bind(threadsMatch[1]).first();
      if (!group) return json({ error: "group_not_found" }, 404);
      const b = await req.json().catch(() => ({}));
      const thread = {
        id: uid("thr"), group_id: threadsMatch[1],
        title: String(b.title || "").trim() || "محادثة جديدة", created_at: nowIso()
      };
      await env.DB.prepare("INSERT INTO threads (id, group_id, title, created_at) VALUES (?,?,?,?)")
        .bind(thread.id, thread.group_id, thread.title, thread.created_at).run();
      return json({ id: thread.id, group_id: thread.group_id, title: thread.title, created_at: thread.created_at, thread });
    }

    // Group Feed
    const feedMatch = path.match(/^\/api\/groups\/([a-zA-Z0-9_-]+)\/feed$/);
    if (method === "GET" && feedMatch) {
      const gid = feedMatch[1];
      await reclaimExpiredLeases(env, { groupId: gid }, ctx);
      const rawThread = url.searchParams.get("thread_id");
      const threadId = rawThread === null ? null : (rawThread === "main" ? "" : rawThread);
      const { results: messages } = threadId !== null
        ? await env.DB.prepare("SELECT * FROM messages WHERE group_id = ? AND thread_id = ? ORDER BY created_at ASC LIMIT 80").bind(gid, threadId).all()
        : await env.DB.prepare("SELECT * FROM messages WHERE group_id = ? ORDER BY created_at ASC LIMIT 80").bind(gid).all();
      const { results: tasks } = threadId !== null
        ? await env.DB.prepare("SELECT * FROM tasks WHERE group_id = ? AND thread_id = ? AND COALESCE(pipeline_stage,'') != 'role_ack' ORDER BY created_at DESC LIMIT 20").bind(gid, threadId).all()
        : await env.DB.prepare("SELECT * FROM tasks WHERE group_id = ? AND COALESCE(pipeline_stage,'') != 'role_ack' ORDER BY created_at DESC LIMIT 20").bind(gid).all();
      const { results: agRows } = await env.DB.prepare("SELECT id, label FROM agent_accounts").all().catch(() => ({ results: [] }));
      const { results: gmRows } = await env.DB.prepare("SELECT id, label FROM gemini_keys").all().catch(() => ({ results: [] }));
      const { results: pvRows } = await env.DB.prepare("SELECT id, label FROM openai_providers").all().catch(() => ({ results: [] }));
      const labelMap = new Map([
        ...(agRows || []).map(r => [r.id, r.label]),
        ...(gmRows || []).map(r => [r.id, r.label]),
        ...(pvRows || []).map(r => [r.id, r.label])
      ]);
      return json({
        messages: (messages || []).map(m => ({ ...m, is_starred: Number(m.is_starred || 0) })),
        tasks: (tasks || []).map(t => ({ ...t, assigned_label: labelMap.get(t.assigned_to) || t.assigned_to, stall: stallInfo(t) }))
      }, 200, { "Cache-Control": "no-store" });
    }

    // Send Message in Group (Supports Leader OR Direct Multi-Target e.g. 2 Workers OR Gemini)
    const msgMatch = path.match(/^\/api\/groups\/([a-zA-Z0-9_-]+)\/messages$/);
    if (method === "POST" && msgMatch) {
      const gid = msgMatch[1];
      const group = await env.DB.prepare("SELECT * FROM groups WHERE id = ?").bind(gid).first();
      if (!group) return json({ error: "group_not_found" }, 404);
      const b = await req.json();
      const now = nowIso();
      const threadId = String(b.thread_id || "").trim() === "main" ? "" : String(b.thread_id || "").trim();
      if (threadId) {
        const thread = await env.DB.prepare("SELECT id FROM threads WHERE id = ? AND group_id = ?").bind(threadId, gid).first();
        if (!thread) return json({ error: "thread_not_found" }, 400);
      }
      let targets = (b.targets && b.targets.length) ? b.targets : ["LEADER"];
      // Smart Auto-Router: "AUTO" alone or anywhere in the list = one routed target.
      const isAuto = targets.some(t => String(t).toUpperCase() === "AUTO");
      if (isAuto) targets = ["AUTO"];
      const compareBatchId = b.compare ? uid("cmp") : (b.compare_batch_id || "");
      if (b.compare && targets.length !== 2) return json({ error: "وضع المقارنة محتاج حسابين بالظبط" }, 400);
      let routed = null;
      let resolved;
      if (isAuto) {
        routed = await resolveAutoRoute(env, group, b.text || "", b.media_urls || []);
        resolved = [routed];
      } else {
        resolved = targets.map(t => {
          if (t === "LEADER") return { t, tType: group.leader_type, tId: group.leader_id, capability: "leader" };
          if (t === "ADVISOR") return { t, tType: group.advisor_type, tId: group.advisor_id, capability: "advisor" };
          const [tType, tId] = String(t).split(":");
          return { t, tType, tId, capability: "advisor" };
        });
      }
      if (resolved.some(r => !r.tType || !r.tId)) {
        return json({ error: "هدف الرسالة ناقص (target لازم يكون LEADER أو ADVISOR أو AUTO أو type:id)" }, 400);
      }
      // User's own chat message stays exactly as written; the outbound
      // task copy is secret-redacted unless redact_secrets:false.
      const redact = b.redact_secrets !== false;
      const taskText = maybeRedact(b.text || "", redact);
      await env.DB.prepare("INSERT INTO messages (id, group_id, sender_type, sender_label, content_md, media_urls_json, thread_id, created_at) VALUES (?,?,?,?,?,?,?,?)")
        .bind(uid("msg"), gid, "user", "أنت", b.text || "(مرفق)", JSON.stringify(b.media_urls || []), threadId, now).run();
      if (routed) {
        await env.DB.prepare("INSERT INTO messages (id, group_id, sender_type, sender_label, content_md, media_urls_json, thread_id, created_at) VALUES (?,?,?,?,?,?,?,?)")
          .bind(uid("msg"), gid, "system", "التوجيه التلقائي",
            `🧭 اتوجّهت الرسالة تلقائيًا إلى ${routed.routed_label} — ${routed.route_reason}.`,
            "[]", threadId, nowIso()).run();
      }

      const createdTasks = [];
      for (const r of resolved) {
        // Normalize target ID (strip accidental type: prefix & trim)
        let targetId = String(r.tId || "").trim().replace(/^(muse|instinct|local_cli|claude_cloud|gemini|openai):/, "");
        const targetType = String(r.tType || "").trim();
        if (["muse", "instinct", "local_cli", "claude_cloud"].includes(targetType)) {
          let accRow = await env.DB.prepare("SELECT id FROM agent_accounts WHERE id = ?").bind(targetId).first();
          if (!accRow) {
            // Fallback: if label was stored instead of id, resolve by exact label
            accRow = await env.DB.prepare("SELECT id FROM agent_accounts WHERE label = ? LIMIT 1").bind(targetId).first();
            if (accRow) targetId = accRow.id;
          }
          if (!accRow) {
            return json({ error: `الحساب المكلّف (${targetId}) مش موجود في جدول الحسابات — عدّل تشكيلة الجروب واختار الحساب المتصل` }, 400);
          }
        }
        const clientSigs = Array.isArray(b.client_signatures) ? b.client_signatures : [];
        const matchedClientSig = clientSigs.find(s =>
          s && s.sig_b64 && s.task_id && s.created_at && s.expires_at &&
          String(s.account_id || "") === targetId &&
          taskText === String(b.text || "")
        );
        const tid = matchedClientSig ? String(matchedClientSig.task_id) : uid("task");
        await env.DB.prepare("INSERT INTO tasks (id, group_id, assigned_to, assigned_type, title, input_text, media_urls_json, status, priority, compare_batch_id, thread_id, created_at, updated_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)")
          .bind(tid, gid, targetId, targetType, (taskText || "مهمة جديدة").slice(0, 60), taskText, JSON.stringify(b.media_urls || []), "pending", normPriority(b.priority), compareBatchId, threadId, now, now).run();
        createdTasks.push(tid);
        if (matchedClientSig) {
          await saveTaskSignature(env, tid, {
            sig_version: TASK_SIG_VERSION,
            sig_signer: "owner_device",
            sig_key_id: String(matchedClientSig.key_id || "owner_device"),
            sig_created_at: String(matchedClientSig.created_at),
            sig_expires_at: String(matchedClientSig.expires_at),
            sig_b64: String(matchedClientSig.sig_b64)
          });
        } else {
          const hubSig = await signTaskWithHub(env, {
            task_id: tid,
            account_id: targetId,
            created_at: now,
            text: taskText
          });
          await saveTaskSignature(env, tid, hubSig);
        }
        await dispatchTask(env, ctx, gid, tid, b.text || "", r.capability, targetType, targetId, taskText || "New Task", redact);
      }
      return json({
        ok: true, tasks: createdTasks, compare_batch_id: compareBatchId || undefined,
        ...(routed ? { routed_to: routed.routed_to, routed_label: routed.routed_label, route_reason: routed.route_reason } : {})
      });
    }

    if (method === "GET" && path === "/api/tasks") {
      await reclaimExpiredLeases(env, {}, ctx);
      const { results } = await env.DB.prepare("SELECT * FROM tasks WHERE COALESCE(pipeline_stage,'') NOT IN ('connection_test','scope_sample','permission_test_delegate','role_ack') ORDER BY created_at DESC LIMIT 50").all();
      const { results: agRows } = await env.DB.prepare("SELECT id, label FROM agent_accounts").all().catch(() => ({ results: [] }));
      const labelMap = new Map((agRows || []).map(r => [r.id, r.label]));
      return json({ tasks: (results || []).map(t => ({ ...t, assigned_label: labelMap.get(t.assigned_to) || t.assigned_to, stall: stallInfo(t) })) }, 200, { "Cache-Control": "no-store" });
    }

    // Diagnose why a pending task wasn't picked up by an agent
    const diagMatch = path.match(/^\/api\/tasks\/([a-zA-Z0-9_-]+)\/diagnose$/);
    if (method === "GET" && diagMatch) {
      const task = await env.DB.prepare("SELECT * FROM tasks WHERE id = ?").bind(diagMatch[1]).first();
      if (!task) return json({ error: "task_not_found" }, 404);
      const acc = await env.DB.prepare("SELECT id, label, provider, link_mode, ping_version, last_ping_at, last_seen FROM agent_accounts WHERE id = ?").bind(task.assigned_to).first();
      const { results: allAccs } = await env.DB.prepare("SELECT id, label, provider, last_ping_at, last_seen, link_mode FROM agent_accounts ORDER BY last_ping_at DESC").all();
      const reasons = [];
      if (!acc) {
        reasons.push(`الحساب المكلّف (${task.assigned_to}) مش موجود في agent_accounts.`);
      } else {
        if (acc.link_mode === "notify_only") reasons.push(`الحساب «${acc.label}» على وضع «تنبيه فقط» فمش بيسحب المهام.`);
        const rawPing = acc.last_ping_at || acc.last_seen || "";
        const pingMs = rawPing ? Date.parse(/^\d{4}-\d{2}-\d{2} /.test(rawPing) ? rawPing.replace(" ", "T") + "Z" : rawPing) : NaN;
        if (!rawPing || isNaN(pingMs)) {
          reasons.push(`الحساب «${acc.label}» (${acc.id}) لسه ما بعتش أي ping للسيرفر.`);
        } else {
          const mins = Math.round((Date.now() - pingMs) / 60000);
          if (mins >= 2) reasons.push(`آخر ping من «${acc.label}» (${acc.id}) كان من ${mins} دقيقة — الـHook غالبًا متوقف أو مربوط بحساب تاني.`);
          else reasons.push(`الحساب «${acc.label}» (${acc.id}) متصل (آخر ping من أقل من دقيقتين). اتأكد إن الموصل والـHook في شات Muse بيضربوا على نفس الرقم بالظبط: ${acc.id}.`);
        }
      }
      return json({
        task_id: task.id,
        status: task.status,
        assigned_to: task.assigned_to,
        assigned_type: task.assigned_type,
        account: acc || null,
        reasons,
        accounts: (allAccs || []).map(a => ({ id: a.id, label: a.label, provider: a.provider, last_ping_at: a.last_ping_at, link_mode: a.link_mode }))
      }, 200, { "Cache-Control": "no-store" });
    }

    // Reassign a pending/failed task directly to a chosen agent account & wake it
    const reassignToMatch = path.match(/^\/api\/tasks\/([a-zA-Z0-9_-]+)\/reassign-to$/);
    if (method === "POST" && reassignToMatch) {
      const task = await env.DB.prepare("SELECT * FROM tasks WHERE id = ?").bind(reassignToMatch[1]).first();
      if (!task) return json({ error: "task_not_found" }, 404);
      const b = await req.json().catch(() => ({}));
      const targetId = String(b.account_id || "").trim();
      const acc = await env.DB.prepare("SELECT * FROM agent_accounts WHERE id = ?").bind(targetId).first();
      if (!acc) return json({ error: "الحساب المختار مش موجود" }, 404);
      const now = nowIso();
      await env.DB.prepare(`UPDATE tasks SET assigned_to = ?, assigned_type = ?, status = 'pending', lease_until = '', ${CLEAR_STALL_SQL}, updated_at = ? WHERE id = ?`)
        .bind(acc.id, acc.provider, now, task.id).run();
      await wakeAgent(env, acc.id, task.id, task.title || "Reassigned task");
      return json({ ok: true, assigned_to: acc.id, assigned_label: acc.label });
    }

    // Job Blueprints
    if (method === "GET" && path === "/api/blueprints") {
      const gid = url.searchParams.get("group_id");
      const q = gid
        ? env.DB.prepare("SELECT * FROM blueprints WHERE group_id = ? ORDER BY created_at DESC").bind(gid)
        : env.DB.prepare("SELECT * FROM blueprints ORDER BY created_at DESC");
      const { results } = await q.all();
      return json({ blueprints: (results || []).map(b => ({ ...b, steps: JSON.parse(b.steps_json || "[]") })) });
    }
    if (method === "POST" && path === "/api/blueprints") {
      const b = await req.json();
      const steps = Array.isArray(b.steps) ? b.steps.filter(x => x && (x.title || x.instructions || x.input_text)) : [];
      if (!b.group_id || !b.name || !steps.length) return json({ error: "group_id وname وsteps مطلوبة" }, 400);
      const group = await env.DB.prepare("SELECT id FROM groups WHERE id = ?").bind(b.group_id).first();
      if (!group) return json({ error: "group_not_found" }, 404);
      const id = uid("bp");
      await env.DB.prepare("INSERT INTO blueprints (id, group_id, name, steps_json, created_at) VALUES (?,?,?,?,?)")
        .bind(id, b.group_id, b.name, JSON.stringify(steps), nowIso()).run();
      return json({ id });
    }
    const runBpMatch = path.match(/^\/api\/groups\/([a-zA-Z0-9_-]+)\/run-blueprint$/);
    if (method === "POST" && runBpMatch) {
      const gid = runBpMatch[1];
      const group = await env.DB.prepare("SELECT * FROM groups WHERE id = ?").bind(gid).first();
      if (!group) return json({ error: "group_not_found" }, 404);
      const b = await req.json();
      const bp = await env.DB.prepare("SELECT * FROM blueprints WHERE id = ? AND group_id = ?").bind(b.blueprint_id, gid).first();
      if (!bp) return json({ error: "blueprint_not_found" }, 404);
      const steps = JSON.parse(bp.steps_json || "[]");
      const created = [];
      const now = nowIso();
      await env.DB.prepare("INSERT INTO messages (id, group_id, sender_type, sender_label, content_md, media_urls_json, created_at) VALUES (?,?,?,?,?,?,?)")
        .bind(uid("msg"), gid, "user", "أنت", `▶️ تشغيل قالب: ${bp.name}${b.input ? "\n" + b.input : ""}`, "[]", now).run();
      for (const st of steps) {
        let tType = st.assigned_type || "", tId = st.assigned_to || "";
        if (!tId || tId === "LEADER") { tType = group.leader_type; tId = group.leader_id; }
        else if (tId.includes(":")) { [tType, tId] = tId.split(":"); }
        if (!tType) tType = "muse";
        const text = [st.instructions || st.input_text || st.title || "", b.input || ""].filter(Boolean).join("\n\n");
        const tid = uid("task");
        await env.DB.prepare("INSERT INTO tasks (id, group_id, assigned_to, assigned_type, title, input_text, media_urls_json, status, priority, created_at, updated_at) VALUES (?,?,?,?,?,?,?,?,?,?,?)")
          .bind(tid, gid, tId, tType, st.title || redactSecrets(text).slice(0, 60) || "مهمة قالب", redactSecrets(text), JSON.stringify(st.media_urls || []), "pending", normPriority(st.priority), now, now).run();
        created.push(tid);
        await dispatchTask(env, ctx, gid, tid, text, "advisor", tType, tId, st.title || "Blueprint task");
      }
      return json({ ok: true, tasks: created });
    }

    // Reassign a failed/stuck task to another worker
    const reassignMatch = path.match(/^\/api\/tasks\/([a-zA-Z0-9_-]+)\/reassign$/);
    if (method === "POST" && reassignMatch) {
      const taskId = reassignMatch[1];
      const task = await env.DB.prepare("SELECT * FROM tasks WHERE id = ?").bind(taskId).first();
      if (!task) return json({ error: "task_not_found" }, 404);
      const b = await req.json().catch(() => ({}));
      let tType = b.assigned_type || "", tId = b.assigned_to || "";
      if (tId && tId.includes(":")) { [tType, tId] = tId.split(":"); }
      if (!tId) {
        const { results: members } = await env.DB.prepare("SELECT * FROM group_members WHERE group_id = ?").bind(task.group_id).all();
        const alt = (members || []).find(m => m.member_id !== task.assigned_to);
        if (alt) { tType = alt.member_type; tId = alt.member_id; }
        else {
          const group = await env.DB.prepare("SELECT * FROM groups WHERE id = ?").bind(task.group_id).first();
          if (group && group.leader_id !== task.assigned_to) { tType = group.leader_type; tId = group.leader_id; }
        }
      }
      if (!tId) return json({ error: "لا يوجد عامل آخر متاح في الجروب" }, 400);
      if (!tType) tType = "muse";
      await env.DB.prepare("UPDATE tasks SET assigned_to=?, assigned_type=?, status='pending', lease_until='', claimed_at='', duration_ms=0, retry_count=0, updated_at=? WHERE id=?")
        .bind(tId, tType, nowIso(), taskId).run();
      await env.DB.prepare("INSERT INTO messages (id, group_id, sender_type, sender_label, content_md, media_urls_json, task_id, created_at) VALUES (?,?,?,?,?,?,?,?)")
        .bind(uid("msg"), task.group_id, "system", "إعادة إسناد", `↪️ أعيد إسناد المهمة «${task.title}» إلى ${tId}.`, "[]", taskId, nowIso()).run();
      await dispatchTask(env, ctx, task.group_id, taskId, task.input_text, "advisor", tType, tId, task.title || "Reassigned task");
      return json({ ok: true, assigned_to: tId, assigned_type: tType });
    }



    // Global search across groups / messages / tasks (admin PIN protected)
    if (method === "GET" && path === "/api/search") {
      const q = String(url.searchParams.get("q") || "").trim();
      if (!q) return json({ groups: [], messages: [], tasks: [] });
      const pattern = `%${q.replace(/[\\%_]/g, "\\$&")}%`;
      const { results: sGroups } = await env.DB.prepare(
        "SELECT id, name FROM groups WHERE name LIKE ? ESCAPE '\\' ORDER BY created_at DESC LIMIT 30"
      ).bind(pattern).all();
      const { results: sMessages } = await env.DB.prepare(
        "SELECT id, group_id, content_md, thread_id, created_at FROM messages WHERE content_md LIKE ? ESCAPE '\\' ORDER BY created_at DESC LIMIT 30"
      ).bind(pattern).all();
      const { results: sTasks } = await env.DB.prepare(
        "SELECT id, group_id, title, status, thread_id FROM tasks WHERE COALESCE(pipeline_stage,'') NOT IN ('connection_test','scope_sample','permission_test_delegate','role_ack') AND (title LIKE ? ESCAPE '\\' OR input_text LIKE ? ESCAPE '\\' OR result_md LIKE ? ESCAPE '\\') ORDER BY created_at DESC LIMIT 30"
      ).bind(pattern, pattern, pattern).all();
      return json({ groups: sGroups || [], messages: sMessages || [], tasks: sTasks || [] });
    }

    // Backup export: structure + relations only. NEVER includes api keys,
    // key hashes, wake emails or trigger URLs.
    if (method === "GET" && path === "/api/backup/export") {
      const { results: bGroups } = await env.DB.prepare("SELECT * FROM groups ORDER BY created_at ASC").all();
      const { results: bMembers } = await env.DB.prepare("SELECT * FROM group_members").all();
      const { results: bBlueprints } = await env.DB.prepare("SELECT * FROM blueprints ORDER BY created_at ASC").all();
      const { results: bThreads } = await env.DB.prepare("SELECT * FROM threads ORDER BY created_at ASC").all();
      const { results: bAccounts } = await env.DB.prepare(
        "SELECT id, provider, label, role_template, custom_prompt, local_tool, fallback_agent_id, link_mode, owner_name, scope_status, approved_scope_json, scope_approved_at FROM agent_accounts ORDER BY created_at ASC"
      ).all();
      const { results: bGemini } = await env.DB.prepare(
        "SELECT id, label, capabilities_json, model_map_json FROM gemini_keys ORDER BY created_at ASC"
      ).all();
      const { results: bProviders } = await env.DB.prepare(
        "SELECT id, label, preset, base_url, model_name, capabilities_json FROM openai_providers ORDER BY created_at ASC"
      ).all();
      return json({
        version: 1,
        exported_at: nowIso(),
        groups: bGroups || [],
        group_members: bMembers || [],
        blueprints: bBlueprints || [],
        threads: bThreads || [],
        accounts: bAccounts || [],
        gemini_keys: bGemini || [],
        providers: bProviders || []
      }, 200, { "Content-Disposition": 'attachment; filename="muse-squad-hub-backup.json"' });
    }

    // Backup import: creates fresh copies with new ids and remapped
    // relations. Never deletes or overwrites existing data. Imported
    // accounts get an unknown random key hash and imported Gemini /
    // OpenAI providers arrive keyless + inactive: all need re-linking.
    if (method === "POST" && path === "/api/backup/import") {
      const body = await req.json().catch(() => null);
      const src = (body && (body.backup || body)) || {};
      const asArray = (v) => Array.isArray(v) ? v : [];
      const counts = { groups: 0, group_members: 0, blueprints: 0, threads: 0, accounts: 0, gemini_keys: 0, providers: 0 };
      const accountMap = {}, geminiMap = {}, providerMap = {}, groupMap = {};
      const remapMemberId = (type, id) => {
        if (!id) return id || "";
        const map = type === "gemini" ? geminiMap : type === "openai" ? providerMap : accountMap;
        return map[id] || id;
      };
      const jsonText = (v, fallback) => {
        if (typeof v === "string" && v) { try { JSON.parse(v); return v; } catch { return fallback; } }
        if (v && typeof v === "object") return JSON.stringify(v);
        return fallback;
      };
      const now = nowIso();

      for (const a of asArray(src.accounts)) {
        const provider = ["muse", "instinct", "local_cli", "claude_cloud"].includes(a.provider) ? a.provider : "muse";
        const id = uid(provider === "instinct" ? "inst" : provider === "local_cli" ? "local" : provider === "claude_cloud" ? "cloud" : "muse");
        const unknownHash = await sha256(crypto.randomUUID() + crypto.randomUUID());
        const importedRole = typeof a.role_template === "string" ? normalizeRoleTemplate(a.role_template) : "core_dev";
        const importedMode = normalizeLinkMode(a.link_mode);
        await env.DB.prepare("INSERT INTO agent_accounts (id, provider, label, role_template, custom_prompt, api_key_hash, ping_version, local_tool, link_mode, owner_name, scope_status, scope_samples_json, approved_scope_json, scope_approved_at, created_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)")
          .bind(id, provider, String(a.label || "حساب مستورد"), importedRole,
            a.custom_prompt || "", unknownHash, 1, a.local_tool || "", importedMode,
            String(a.owner_name || "").trim().slice(0, 80),
            importedMode === "notify_only" ? "notify_only" : "pending_samples",
            JSON.stringify(scopeSamplesForRole(importedRole)), "[]", "", now).run();
        if (a.id) accountMap[a.id] = id;
        counts.accounts++;
      }
      for (const a of asArray(src.accounts)) {
        const newId = a.id && accountMap[a.id];
        const fbNew = a.fallback_agent_id && accountMap[a.fallback_agent_id];
        if (newId && fbNew && fbNew !== newId) {
          await env.DB.prepare("UPDATE agent_accounts SET fallback_agent_id = ? WHERE id = ?").bind(fbNew, newId).run();
        }
      }
      for (const k of asArray(src.gemini_keys)) {
        const id = uid("gem");
        await env.DB.prepare("INSERT INTO gemini_keys (id, label, api_key, capabilities_json, model_map_json, status, created_at) VALUES (?,?,?,?,?,?,?)")
          .bind(id, String(k.label || "Gemini مستورد"), "",
            jsonText(k.capabilities_json ?? k.capabilities, '["voice","advisor","vision"]'),
            jsonText(k.model_map_json ?? k.model_map, '{"voice":"gemini-helium","advisor":"gemini-helium","vision":"gemini-helium","image_gen":"gemini-2.5-flash-image","video_gen":"gemini-omni-1.2-flash","leader":"gemini-helium"}'),
            "inactive", now).run();
        if (k.id) geminiMap[k.id] = id;
        counts.gemini_keys++;
      }
      for (const pr of asArray(src.providers)) {
        const id = uid("oai");
        const prPreset = normPreset(pr.preset);
        await env.DB.prepare("INSERT INTO openai_providers (id, label, preset, base_url, api_key, model_name, capabilities_json, status, created_at) VALUES (?,?,?,?,?,?,?,?,?)")
          .bind(id, String(pr.label || "مزود مستورد"), prPreset, isWorkersAi(prPreset) ? "" : (pr.base_url || ""), "",
            pr.model_name || OPENAI_PRESETS[prPreset]?.model_name || "", jsonText(pr.capabilities_json ?? pr.capabilities, "[]"),
            // Workers AI needs no key, so an imported one is ready as-is.
            isWorkersAi(prPreset) ? "active" : "inactive", now).run();
        if (pr.id) providerMap[pr.id] = id;
        counts.providers++;
      }
      for (const g of asArray(src.groups)) {
        const id = uid("grp");
        await env.DB.prepare("INSERT INTO groups (id, name, category, leader_type, leader_id, advisor_type, advisor_id, leader_job, advisor_job, pinned_memory, pipeline_mode, max_auto_loops, created_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)")
          .bind(id, String(g.name || "جروب مستورد"), g.category || "coding",
            g.leader_type || "muse", remapMemberId(g.leader_type || "muse", g.leader_id || ""),
            g.advisor_type || "", g.advisor_id ? remapMemberId(g.advisor_type, g.advisor_id) : "",
            g.leader_job || "", g.advisor_job || "",
            g.pinned_memory || "", Number(g.pipeline_mode) === 1 ? 1 : 0, normMaxLoops(g.max_auto_loops, 2), now).run();
        if (g.id) groupMap[g.id] = id;
        counts.groups++;
      }
      for (const t of asArray(src.threads)) {
        if (!t.group_id || !groupMap[t.group_id]) continue;
        await env.DB.prepare("INSERT INTO threads (id, group_id, title, created_at) VALUES (?,?,?,?)")
          .bind(uid("thr"), groupMap[t.group_id], String(t.title || "محادثة مستوردة"), now).run();
        counts.threads++;
      }
      for (const m of asArray(src.group_members)) {
        if (!m.group_id || !groupMap[m.group_id]) continue;
        if (!["muse", "instinct", "gemini", "local_cli", "claude_cloud", "openai"].includes(m.member_type)) continue;
        await env.DB.prepare("INSERT INTO group_members (id, group_id, member_type, member_id, role_label, role_prompt, job_template) VALUES (?,?,?,?,?,?,?)")
          .bind(uid("mem"), groupMap[m.group_id], m.member_type,
            remapMemberId(m.member_type, m.member_id || ""),
            String(m.role_label || m.member_id || "عضو"), m.role_prompt || "", m.job_template || "").run();
        counts.group_members++;
      }
      for (const bp of asArray(src.blueprints)) {
        if (!bp.group_id || !groupMap[bp.group_id]) continue;
        let steps = [];
        try { steps = Array.isArray(bp.steps) ? bp.steps : JSON.parse(bp.steps_json || "[]"); } catch { steps = []; }
        steps = (Array.isArray(steps) ? steps : []).map(st => {
          if (!st || typeof st !== "object") return st;
          const copy = { ...st };
          if (typeof copy.assigned_to === "string" && copy.assigned_to.includes(":")) {
            const [tType, tId] = copy.assigned_to.split(":");
            copy.assigned_to = `${tType}:${remapMemberId(tType, tId)}`;
          } else if (copy.assigned_to) {
            copy.assigned_to = remapMemberId(copy.assigned_type || "muse", copy.assigned_to);
          }
          return copy;
        });
        await env.DB.prepare("INSERT INTO blueprints (id, group_id, name, steps_json, created_at) VALUES (?,?,?,?,?)")
          .bind(uid("bp"), groupMap[bp.group_id], String(bp.name || "قالب مستورد"), JSON.stringify(steps), now).run();
        counts.blueprints++;
      }

      return json({
        ok: true,
        imported: counts,
        id_map: { accounts: accountMap, gemini_keys: geminiMap, providers: providerMap, groups: groupMap },
        note: "اتنشئت نسخ جديدة من غير ما نمسح أي بيانات موجودة. الحسابات المستوردة بهاش عشوائي غير معروف ومحتاجة إعادة ربط بمفاتيح جديدة، ومفاتيح Gemini ومزودين OpenAI المستوردين من غير مفاتيح وحالتهم inactive — حط المفاتيح وفعّلهم من الإعدادات (PATCH) قبل الاستخدام."
      });
    }

    // Web Push (VAPID) subscription
    if (method === "GET" && path === "/api/push/public-key") {
      return json({ public_key: env.VAPID_PUBLIC_KEY || "", enabled: Boolean(env.VAPID_PUBLIC_KEY && env.VAPID_PRIVATE_KEY) });
    }
    if (method === "POST" && path === "/api/push/subscribe") {
      const b = await req.json().catch(() => ({}));
      const endpoint = b.endpoint || "";
      const p256dh = b.keys?.p256dh || b.p256dh || "";
      const auth = b.keys?.auth || b.auth || "";
      if (!endpoint || !p256dh || !auth) return json({ error: "بيانات اشتراك الإشعارات ناقصة" }, 400);
      await env.DB.prepare(
        "INSERT INTO push_subscriptions (id, endpoint, p256dh, auth, created_at) VALUES (?,?,?,?,?) " +
        "ON CONFLICT(endpoint) DO UPDATE SET p256dh = excluded.p256dh, auth = excluded.auth"
      ).bind(uid("push"), endpoint, p256dh, auth, nowIso()).run();
      return json({ ok: true });
    }

    // Pinned group memory
    const memMatch = path.match(/^\/api\/groups\/([a-zA-Z0-9_-]+)\/memory$/);
    if (method === "PATCH" && memMatch) {
      const gid = memMatch[1];
      const group = await env.DB.prepare("SELECT id FROM groups WHERE id = ?").bind(gid).first();
      if (!group) return json({ error: "group_not_found" }, 404);
      const b = await req.json().catch(() => ({}));
      const mem = String(b.pinned_memory ?? "").slice(0, 8000);
      await env.DB.prepare("UPDATE groups SET pinned_memory = ? WHERE id = ?").bind(mem, gid).run();
      return json({ ok: true, pinned_memory: mem });
    }

    // Kill switch: cancel all pending tasks in a group
        // Cancel any single pending or in_progress task
    const cancelTaskMatch = path.match(/^\/api\/tasks\/([a-zA-Z0-9_-]+)\/cancel$/);
    if (method === "POST" && cancelTaskMatch) {
      const taskId = cancelTaskMatch[1];
      const task = await env.DB.prepare("SELECT * FROM tasks WHERE id = ?").bind(taskId).first();
      if (!task) return json({ error: "task_not_found" }, 404);
      if (task.status === "done" || task.status === "cancelled") {
        return json({ ok: true, already_final: true, status: task.status });
      }
      const now = nowIso();
      await env.DB.prepare(
        "UPDATE tasks SET status = 'cancelled', result_md = '🛑 تم إلغاء المهمة يدويًا', lease_until = '', waiting_approval_at = '', waiting_reason = '', updated_at = ? WHERE id = ?"
      ).bind(now, taskId).run();
      return json({ ok: true, task_id: taskId, status: "cancelled" });
    }

        // Requeue a stuck in_progress or failed task back to pending immediately
    const requeueTaskMatch = path.match(/^\/api\/tasks\/([a-zA-Z0-9_-]+)\/requeue$/);
    if (method === "POST" && requeueTaskMatch) {
      const taskId = requeueTaskMatch[1];
      const task = await env.DB.prepare("SELECT * FROM tasks WHERE id = ?").bind(taskId).first();
      if (!task) return json({ error: "task_not_found" }, 404);
      const now = nowIso();
      await env.DB.prepare(
        "UPDATE tasks SET status = 'pending', lease_until = '', waiting_approval_at = '', waiting_reason = '', updated_at = ? WHERE id = ?"
      ).bind(now, taskId).run();
      await env.DB.prepare("UPDATE agent_accounts SET ping_version = ping_version + 1 WHERE id = ?").bind(task.assigned_to).run().catch(() => {});
      return json({ ok: true, task_id: taskId, status: "pending" });
    }

    const clearMatch = path.match(/^\/api\/groups\/([a-zA-Z0-9_-]+)\/clear-queue$/);
    if (method === "POST" && clearMatch) {
      const gid = clearMatch[1];
      const group = await env.DB.prepare("SELECT id FROM groups WHERE id = ?").bind(gid).first();
      if (!group) return json({ error: "group_not_found" }, 404);
      const clearNow = nowIso();
      const upd = await env.DB.prepare(
        `UPDATE tasks SET status='failed', result_md='تم الإلغاء يدوياً بواسطة المستخدم', lease_until='', duration_ms=${DURATION_SQL}, updated_at=? WHERE group_id=? AND status='pending'`
      ).bind(clearNow, clearNow, gid).run();
      const cancelled = upd.meta.changes || 0;
      await env.DB.prepare("INSERT INTO messages (id, group_id, sender_type, sender_label, content_md, media_urls_json, created_at) VALUES (?,?,?,?,?,?,?)")
        .bind(uid("msg"), gid, "system", "إيقاف الطوارئ", `🛑 تم إلغاء ${cancelled} مهمة معلّقة يدوياً بواسطة المستخدم.`, "[]", nowIso()).run();
      return json({ ok: true, cancelled });
    }

    // Compare judge: Gemini advisor picks / merges the two solutions
    if (method === "POST" && path === "/api/tasks/compare-judge") {
      const b = await req.json().catch(() => ({}));
      let pair = [];
      if (Array.isArray(b.task_ids) && b.task_ids.length === 2) {
        for (const id of b.task_ids) {
          const t = await env.DB.prepare("SELECT * FROM tasks WHERE id = ?").bind(id).first();
          if (t) pair.push(t);
        }
      } else if (b.compare_batch_id) {
        const { results } = await env.DB.prepare("SELECT * FROM tasks WHERE compare_batch_id = ? ORDER BY created_at ASC LIMIT 2").bind(b.compare_batch_id).all();
        pair = results || [];
      }
      if (pair.length !== 2) return json({ error: "محتاج مهمتين للمقارنة" }, 400);
      if (pair.some(t => t.status !== "done" || !(t.result_md || "").trim())) {
        return json({ error: "الحلّين لسه ما اكتملوش، استنى لما الاتنين يخلصوا" }, 400);
      }
      const memPrefix = await groupMemoryPrefix(env, pair[0].group_id);
      const judgePrompt = redactSecrets(`${memPrefix}انت حكم محايد. قارن بين الحلّين دول لنفس الطلب، اختار الأفضل أو ادمجهم في نسخة نهائية واحدة، واشرح اختيارك باختصار في الأول وبعدين اعرض النسخة النهائية كاملة.\n\nالطلب الأصلي:\n${pair[0].input_text}\n\n--- الحل الأول (${pair[0].assigned_to}) ---\n${pair[0].result_md}\n\n--- الحل الثاني (${pair[1].assigned_to}) ---\n${pair[1].result_md}`);
      try {
        const out = await callGeminiWithRotation(env, "advisor", [{ role: "user", parts: [{ text: judgePrompt }] }]);
        await env.DB.prepare("INSERT INTO messages (id, group_id, sender_type, sender_label, content_md, media_urls_json, created_at) VALUES (?,?,?,?,?,?,?)")
          .bind(uid("msg"), pair[0].group_id, "gemini", `✨ حكم Gemini (${out.keyLabel})`, out.text, "[]", nowIso()).run();
        return json({ ok: true, verdict: out.text });
      } catch (e) {
        return json({ error: "فشل حكم Gemini: " + String(e.message || e) }, 502);
      }
    }

    // Export code as a private GitHub Gist (only when GITHUB_TOKEN is set)
    if (method === "POST" && path === "/api/export/gist") {
      if (!env.GITHUB_TOKEN) return json({ error: "رفع Gist مش مفعّل: حط GITHUB_TOKEN في متغيرات Cloudflare الأول" }, 400);
      const b = await req.json().catch(() => ({}));
      const content = String(b.content || "");
      if (!content.trim()) return json({ error: "مفيش محتوى لرفعه" }, 400);
      const filename = String(b.filename || "muse-hub-code.txt").replace(/[^a-zA-Z0-9._-]/g, "_");
      const res = await fetch("https://api.github.com/gists", {
        method: "POST",
        headers: {
          "Authorization": `Bearer ${env.GITHUB_TOKEN}`,
          "Accept": "application/vnd.github+json",
          "X-GitHub-Api-Version": "2022-11-28",
          "User-Agent": AGENT_USER_AGENT,
          "Content-Type": "application/json"
        },
        body: JSON.stringify({ description: b.description || "Muse Squad Hub code export", public: false, files: { [filename]: { content } } })
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) return json({ error: "فشل إنشاء Gist: " + (data.message || ("HTTP " + res.status)) }, 502);
      return json({ ok: true, url: data.html_url || "" });
    }

    return json({ error: "not_found" }, 404);
  },

  // Cron trigger (wrangler [triggers] crons): run due scheduled tasks.
  // Each due row creates a chat message + task for the group leader (same
  // shape as sending a message), wakes the agent, sends Web Push, then
  // advances next_run_at from cron_label — or disables itself with a chat
  // note when the label is empty/ununderstood (one-time schedule).
  async scheduled(event, env, ctx) {
    const now = nowIso();
    try {
      const cutoff = new Date(Date.now() - CONNECTION_TEST_TIMEOUT_MS).toISOString();
      await env.DB.prepare("UPDATE connection_tests SET status = 'no_reply', detail = 'عدّت مهلة 5 دقائق من غير رد', done_at = ?, updated_at = ? WHERE status = 'testing' AND sent_at != '' AND sent_at < ?")
        .bind(now, now, cutoff).run();
    } catch { /* table may not be migrated yet */ }
    await notifyStalledTasks(env);
    let due = [];
    try {
      const { results } = await env.DB.prepare(
        "SELECT * FROM scheduled_tasks WHERE enabled = 1 AND COALESCE(next_run_at,'') != '' AND next_run_at <= ? ORDER BY next_run_at ASC LIMIT 50"
      ).bind(now).all();
      due = results || [];
    } catch { return { ok: true, ran: 0 }; }
    let ran = 0;
    for (const item of due) {
      try {
        const group = await env.DB.prepare("SELECT * FROM groups WHERE id = ?").bind(item.group_id).first();
        if (!group) {
          await env.DB.prepare("UPDATE scheduled_tasks SET enabled = 0 WHERE id = ?").bind(item.id).run();
          continue;
        }
        const prompt = String(item.prompt || "");
        const taskText = redactSecrets(prompt);
        const tid = uid("task");
        const runNow = nowIso();
        await env.DB.prepare("INSERT INTO messages (id, group_id, sender_type, sender_label, content_md, media_urls_json, thread_id, created_at) VALUES (?,?,?,?,?,?,?,?)")
          .bind(uid("msg"), item.group_id, "user", "أنت", `⏰ مهمة مجدولة:\n${prompt}`, "[]", "", runNow).run();
        await env.DB.prepare(
          "INSERT INTO tasks (id, group_id, assigned_to, assigned_type, title, input_text, media_urls_json, status, priority, thread_id, created_at, updated_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)"
        ).bind(tid, item.group_id, group.leader_id, group.leader_type,
          taskText.slice(0, 60) || "مهمة مجدولة", taskText, "[]", "pending", 2, "", runNow, runNow).run();
        await dispatchTask(env, ctx, item.group_id, tid, prompt, "leader", group.leader_type, group.leader_id, taskText || "Scheduled task");
        pushLater(ctx, sendPushToAll(env, {
          title: `⏰ ${group.name || "Muse Squad Hub"}`,
          body: `مهمة مجدولة بدأت: ${prompt.slice(0, 120)}`,
          url: `/?group=${item.group_id}`,
          group_id: item.group_id
        }));
        const next = nextRunAfter(item.cron_label, new Date());
        if (next) {
          await env.DB.prepare("UPDATE scheduled_tasks SET next_run_at = ? WHERE id = ?").bind(next, item.id).run();
        } else {
          await env.DB.prepare("UPDATE scheduled_tasks SET enabled = 0, next_run_at = '' WHERE id = ?").bind(item.id).run();
          if (String(item.cron_label || "").trim()) {
            await env.DB.prepare("INSERT INTO messages (id, group_id, sender_type, sender_label, content_md, media_urls_json, thread_id, created_at) VALUES (?,?,?,?,?,?,?,?)")
              .bind(uid("msg"), item.group_id, "system", "مهام مجدولة",
                `⏰ المهمة المجدولة اتنفذت واتعطّلت بعدها لأن صيغة التكرار «${item.cron_label}» غير مفهومة. الصيغ المدعومة: hourly / daily / weekly أو every N hours|days أو «كل N ساعة|يوم».`,
                "[]", "", nowIso()).run();
          }
        }
        ran++;
      } catch { /* one bad schedule must not block the rest */ }
    }
    return { ok: true, ran };
  }
};
