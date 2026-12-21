import { APP_HTML, MANIFEST_JSON, SW_JS, ICON_SVG } from "./ui.js";
import { ROLE_PROMPTS, PROMPT_LIBRARY } from "./prompts.js";

const json = (data, status = 200, extraHeaders = {}) =>
  new Response(JSON.stringify(data), {
    status,
    headers: { "Content-Type": "application/json; charset=utf-8", ...extraHeaders }
  });

const nowIso = () => new Date().toISOString();
const uid = (p) => `${p}_${crypto.randomUUID().slice(0, 10)}`;

async function sha256(str) {
  const buf = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(str));
  return [...new Uint8Array(buf)].map(b => b.toString(16).padStart(2, "0")).join("");
}

function checkAdmin(req, env) {
  if (!env.APP_ADMIN_PIN) return true;
  return req.headers.get("X-Admin-Pin") === env.APP_ADMIN_PIN;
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

async function wakeAgent(env, accountId, taskId, title) {
  const acc = await env.DB.prepare("SELECT * FROM agent_accounts WHERE id = ?").bind(accountId).first();
  if (!acc) return;
  // Always bump ping_version for Muse Zero-Token Hooks
  await env.DB.prepare("UPDATE agent_accounts SET ping_version = ping_version + 1 WHERE id = ?")
    .bind(accountId).run();

  // If Instinct & configured with Resend + wake_email, send instant Push email
  if (acc.provider === "instinct" && acc.wake_email && env.RESEND_API_KEY) {
    await fetch("https://api.resend.com/emails", {
      method: "POST",
      headers: {
        "Authorization": `Bearer ${env.RESEND_API_KEY}`,
        "Content-Type": "application/json"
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

const normPriority = (v) => [1,2,3].includes(Number(v)) ? Number(v) : 2;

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

// Auto-retry / failover: reclaim expired in_progress leases.
async function reclaimExpiredLeases(env, filter = {}) {
  const now = nowIso();
  let q = "SELECT * FROM tasks WHERE status = 'in_progress' AND lease_until != '' AND lease_until < ?";
  const binds = [now];
  if (filter.accountId) { q += " AND assigned_to = ?"; binds.push(filter.accountId); }
  if (filter.groupId) { q += " AND group_id = ?"; binds.push(filter.groupId); }
  const { results } = await env.DB.prepare(q).bind(...binds).all();
  for (const t of (results || [])) {
    const retry = Number(t.retry_count || 0), max = Number(t.max_retries ?? 2);
    if (retry < max) {
      const upd = await env.DB.prepare("UPDATE tasks SET status='pending', lease_until='', retry_count=retry_count+1, updated_at=? WHERE id=? AND status='in_progress' AND lease_until < ?")
        .bind(now, t.id, now).run();
      if (upd.meta.changes && t.assigned_type !== "gemini") await wakeAgent(env, t.assigned_to, t.id, t.title || "Retry task");
    } else {
      const upd = await env.DB.prepare("UPDATE tasks SET status='failed', lease_until='', updated_at=? WHERE id=? AND status='in_progress' AND lease_until < ?")
        .bind(now, t.id, now).run();
      if (upd.meta.changes) {
        await env.DB.prepare("INSERT INTO messages (id, group_id, sender_type, sender_label, content_md, media_urls_json, task_id, created_at) VALUES (?,?,?,?,?,?,?,?)")
          .bind(uid("msg"), t.group_id, "system", "تنبيه تعطل", `⚠️ المهمة «${t.title}» تعطلت بعد ${max} محاولات إعادة ولم تكتمل. [REASSIGN:${t.id}]`, "[]", t.id, now).run();
      }
    }
  }
}

async function runGeminiTask(env, ctx, groupId, taskId, text, capability) {
  ctx.waitUntil((async () => {
    try {
      const out = await callGeminiWithRotation(env, capability, [{ role: "user", parts: [{ text: text || "" }] }]);
      await env.DB.prepare("UPDATE tasks SET status='done', result_md=?, updated_at=? WHERE id=?").bind(out.text, nowIso(), taskId).run();
      await env.DB.prepare("INSERT INTO messages (id, group_id, sender_type, sender_label, content_md, task_id, created_at) VALUES (?,?,?,?,?,?,?)")
        .bind(uid("msg"), groupId, "gemini", `Gemini (${out.keyLabel})`, out.text, taskId, nowIso()).run();
    } catch (e) {
      await env.DB.prepare("UPDATE tasks SET status='failed', result_md=?, updated_at=? WHERE id=?").bind(String(e.message), nowIso(), taskId).run();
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
    const modelMap = JSON.parse(k.model_map_json || "{}");
    const model = overrideModel || modelMap[capability] || "gemini-helium";
    const url = `https://generativelanguage.googleapis.com/v1beta/models/${model}:generateContent?key=${encodeURIComponent(k.api_key)}`;
    const res = await fetch(url, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ contents })
    });
    if (res.status === 429) {
      await env.DB.prepare("UPDATE gemini_keys SET last_error = ? WHERE id = ?")
        .bind("429 Quota — rotated", k.id).run();
      lastErr = "Quota exceeded on key " + k.label;
      continue;
    }
    const data = await res.json();
    if (!res.ok) {
      lastErr = data?.error?.message || `HTTP ${res.status}`;
      continue;
    }
    const text = (data?.candidates?.[0]?.content?.parts || []).map(p => p.text || "").join("\n").trim();
    await env.DB.prepare("UPDATE gemini_keys SET requests_today=requests_today+1, est_tokens_today=est_tokens_today+?, last_reset_date=? WHERE id=?")
      .bind(Number(data?.usageMetadata?.totalTokenCount || 0), todayUtc, k.id).run().catch(() => {});
    return { text, raw: data, keyLabel: k.label, model };
  }
  throw new Error(lastErr);
}

export default {
  async fetch(req, env, ctx) {
    const url = new URL(req.url);
    const path = url.pathname;
    const method = req.method;

    // Static PWA routes
    if (method === "GET" && path === "/") return new Response(APP_HTML, { headers: { "Content-Type": "text/html; charset=utf-8" } });
    if (method === "GET" && path === "/manifest.json") return new Response(MANIFEST_JSON, { headers: { "Content-Type": "application/manifest+json" } });
    if (method === "GET" && path === "/sw.js") return new Response(SW_JS, { headers: { "Content-Type": "application/javascript" } });
    if (method === "GET" && path === "/icon.svg") return new Response(ICON_SVG, { headers: { "Content-Type": "image/svg+xml" } });

    // 1. PUBLIC ZERO-TOKEN PING (for Muse Hooks — no secrets, no task content)
    const pingMatch = path.match(/^\/ping\/([a-zA-Z0-9_-]+)$/);
    if (method === "GET" && pingMatch) {
      const accountId = pingMatch[1];
      const acc = await env.DB.prepare("SELECT ping_version FROM agent_accounts WHERE id = ?").bind(accountId).first();
      if (!acc) return json({ error: "not_found" }, 404);
      const pending = await env.DB.prepare("SELECT COUNT(*) as c FROM tasks WHERE assigned_to = ? AND status = 'pending'").bind(accountId).first();
      return json({ version: acc.ping_version, pending: pending?.c || 0 }, 200, { "Cache-Control": "no-store" });
    }

    // 2. AGENT API: ATOMIC CLAIM NEXT TASK (Muse Custom Connector / Instinct REST API)
    const nextMatch = path.match(/^\/api\/accounts\/([a-zA-Z0-9_-]+)\/next-task$/);
    if (method === "GET" && nextMatch) {
      const accountId = nextMatch[1];
      const acc = await authAgent(req, env, accountId);
      if (!acc) return json({ error: "unauthorized" }, 401);

      const now = nowIso();
      await env.DB.prepare("UPDATE agent_accounts SET last_seen = ? WHERE id = ?").bind(now, accountId).run();
      // Reclaim expired leases with auto-retry / failover
      await reclaimExpiredLeases(env, { accountId });

      const task = await env.DB.prepare("SELECT * FROM tasks WHERE assigned_to = ? AND status = 'pending' ORDER BY priority ASC, created_at ASC LIMIT 1")
        .bind(accountId).first();
      if (!task) return json({ task: null });

      const leaseUntil = new Date(Date.now() + 15 * 60 * 1000).toISOString();
      const upd = await env.DB.prepare("UPDATE tasks SET status = 'in_progress', lease_until = ?, updated_at = ? WHERE id = ? AND status = 'pending'")
        .bind(leaseUntil, now, task.id).run();
      if (!upd.meta.changes) return json({ task: null });

      return json({
        task: {
          task_id: task.id,
          group_id: task.group_id,
          title: task.title,
          instructions: task.input_text,
          media_urls: JSON.parse(task.media_urls_json || "[]"),
          priority: task.priority ?? 2,
          retry_count: task.retry_count ?? 0,
          lease_until: leaseUntil
        }
      });
    }

    // 3. AGENT API: LEADER DELEGATE SUB-TASKS
    const delMatch = path.match(/^\/api\/tasks\/([a-zA-Z0-9_-]+)\/delegate$/);
    if (method === "POST" && delMatch) {
      const parentId = delMatch[1];
      const parent = await env.DB.prepare("SELECT * FROM tasks WHERE id = ?").bind(parentId).first();
      if (!parent) return json({ error: "task_not_found" }, 404);
      const acc = await authAgent(req, env, parent.assigned_to);
      if (!acc) return json({ error: "unauthorized" }, 401);

      const body = await req.json();
      const subtasks = body.subtasks || [];
      const created = [];
      for (const st of subtasks) {
        const tid = uid("task");
        const now = nowIso();
        await env.DB.prepare(
          "INSERT INTO tasks (id, group_id, parent_task_id, assigned_to, assigned_type, title, input_text, media_urls_json, status, priority, created_at, updated_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)"
        ).bind(tid, parent.group_id, parentId, st.assigned_to, st.assigned_type || "muse", st.title || "Sub-task", st.instructions || "", JSON.stringify(st.media_urls || []), "pending", normPriority(st.priority), now, now).run();
        await wakeAgent(env, st.assigned_to, tid, st.title || "Sub-task");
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

      if (task.status === "done") return json({ ok: true, idempotent: true });
      const body = await req.json();
      const now = nowIso();
      await env.DB.prepare("UPDATE tasks SET status = 'done', result_md = ?, output_files_json = ?, updated_at = ? WHERE id = ?")
        .bind(body.result_md || "", JSON.stringify(body.output_files || []), now, taskId).run();

      await env.DB.prepare("INSERT INTO messages (id, group_id, sender_type, sender_label, content_md, media_urls_json, task_id, created_at) VALUES (?,?,?,?,?,?,?,?)")
        .bind(uid("msg"), task.group_id, acc.provider, acc.label, body.result_md || "(تم التنفيذ)", JSON.stringify(body.output_files || []), taskId, now).run();

      // If this was a sub-task and all siblings are done, wake parent Leader
      if (task.parent_task_id) {
        const rem = await env.DB.prepare("SELECT COUNT(*) as c FROM tasks WHERE parent_task_id = ? AND status != 'done'").bind(task.parent_task_id).first();
        if ((rem?.c || 0) === 0) {
          const parent = await env.DB.prepare("SELECT * FROM tasks WHERE id = ?").bind(task.parent_task_id).first();
          if (parent) await wakeAgent(env, parent.assigned_to, parent.id, "All workers finished");
        }
      }
      return json({ ok: true });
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
          headers: { "Content-Type": "application/json" },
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

    // Agents CRUD (Muse & Instinct)
    if (method === "GET" && path === "/api/accounts/agents") {
      const { results } = await env.DB.prepare("SELECT id, provider, label, role_template, ping_version, wake_email, last_seen, created_at FROM agent_accounts ORDER BY created_at DESC").all();
      return json({ accounts: results || [] });
    }
    if (method === "POST" && path === "/api/accounts/agents") {
      const body = await req.json();
      const id = uid(body.provider === "instinct" ? "inst" : "muse");
      const rawKey = `msh_${crypto.randomUUID().replace(/-/g, "")}`;
      const hash = await sha256(rawKey);
      const pr = (ROLE_PROMPTS.find(p => p.id === body.role_template) || {}).prompt || "";
      await env.DB.prepare("INSERT INTO agent_accounts (id, provider, label, role_template, custom_prompt, api_key_hash, ping_version, wake_email, created_at) VALUES (?,?,?,?,?,?,?,?,?)")
        .bind(id, body.provider || "muse", body.label, body.role_template || "core_dev", body.custom_prompt || pr, hash, 1, body.wake_email || "", nowIso()).run();

      const setup_prompt = body.provider === "instinct"
        ? `اربطني بسيرفر ${url.origin} عبر REST API (Authorization: Bearer ${rawKey} — ضعه في الـ Vault).\nالسحب: GET ${url.origin}/api/accounts/${id}/next-task\nالرفع: POST ${url.origin}/api/tasks/{task_id}/complete\nعند وصول إيميل [TASK-WAKE] استيقظ فوراً ونفذ المهمة.\n\nدوري الثابت:\n${pr}`
        : `1) أنشئ Custom Connector على ${url.origin}/api بالمفتاح التالي في صفحة الإدخال الآمن: ${rawKey} (الهيدر: Authorization: Bearer) واضبط الصلاحيات على Allow.\n\n2) أنشئ Hook يراقب ${url.origin}/ping/${id} كل 20 ثانية (صفر توكنز) وعند تغير version اسحب المهمة من ${url.origin}/api/accounts/${id}/next-task ونفذها وارفعها إلى ${url.origin}/api/tasks/{task_id}/complete.\n\n3) دوري الثابت:\n${pr}`;
      return json({ id, api_key: rawKey, setup_prompt });
    }

    // Multi-Gemini Keys CRUD
    if (method === "GET" && path === "/api/accounts/gemini") {
      const { results } = await env.DB.prepare("SELECT id, label, capabilities_json, model_map_json, status, last_error, requests_today, est_tokens_today, last_reset_date, created_at FROM gemini_keys ORDER BY created_at DESC").all();
      return json({ keys: results || [] });
    }
    if (method === "POST" && path === "/api/accounts/gemini") {
      const body = await req.json();
      const id = uid("gem");
      await env.DB.prepare("INSERT INTO gemini_keys (id, label, api_key, capabilities_json, created_at) VALUES (?,?,?,?,?)")
        .bind(id, body.label, body.api_key, JSON.stringify(body.capabilities || ["voice", "advisor", "vision"]), nowIso()).run();
      return json({ id });
    }

    // Groups CRUD
    if (method === "GET" && path === "/api/groups") {
      const { results: groups } = await env.DB.prepare("SELECT * FROM groups ORDER BY created_at DESC").all();
      const { results: members } = await env.DB.prepare("SELECT * FROM group_members").all();
      const enriched = (groups || []).map(g => ({ ...g, members: (members || []).filter(m => m.group_id === g.id) }));
      return json({ groups: enriched });
    }
    if (method === "POST" && path === "/api/groups") {
      const b = await req.json();
      const gid = uid("grp");
      await env.DB.prepare("INSERT INTO groups (id, name, category, leader_type, leader_id, advisor_type, advisor_id, created_at) VALUES (?,?,?,?,?,?,?,?)")
        .bind(gid, b.name, b.category || "coding", b.leader_type || "muse", b.leader_id, b.advisor_type || "", b.advisor_id || "", nowIso()).run();
      for (const m of (b.members || [])) {
        await env.DB.prepare("INSERT INTO group_members (id, group_id, member_type, member_id, role_label, role_prompt) VALUES (?,?,?,?,?,?)")
          .bind(uid("mem"), gid, m.member_type, m.member_id, m.role_label || m.member_id, m.role_prompt || "").run();
      }
      return json({ id: gid });
    }

    // Group Feed
    const feedMatch = path.match(/^\/api\/groups\/([a-zA-Z0-9_-]+)\/feed$/);
    if (method === "GET" && feedMatch) {
      const gid = feedMatch[1];
      await reclaimExpiredLeases(env, { groupId: gid });
      const { results: messages } = await env.DB.prepare("SELECT * FROM messages WHERE group_id = ? ORDER BY created_at ASC LIMIT 80").bind(gid).all();
      const { results: tasks } = await env.DB.prepare("SELECT * FROM tasks WHERE group_id = ? ORDER BY created_at DESC LIMIT 20").bind(gid).all();
      return json({ messages: messages || [], tasks: tasks || [] });
    }

    // Send Message in Group (Supports Leader OR Direct Multi-Target e.g. 2 Workers OR Gemini)
    const msgMatch = path.match(/^\/api\/groups\/([a-zA-Z0-9_-]+)\/messages$/);
    if (method === "POST" && msgMatch) {
      const gid = msgMatch[1];
      const group = await env.DB.prepare("SELECT * FROM groups WHERE id = ?").bind(gid).first();
      if (!group) return json({ error: "group_not_found" }, 404);
      const b = await req.json();
      const now = nowIso();
      await env.DB.prepare("INSERT INTO messages (id, group_id, sender_type, sender_label, content_md, media_urls_json, created_at) VALUES (?,?,?,?,?,?,?)")
        .bind(uid("msg"), gid, "user", "أنت", b.text || "(مرفق)", JSON.stringify(b.media_urls || []), now).run();

      const targets = (b.targets && b.targets.length) ? b.targets : ["LEADER"];
      for (const t of targets) {
        const [tType, tId] = t === "LEADER" ? [group.leader_type, group.leader_id] : t.split(":");
        const tid = uid("task");
        await env.DB.prepare("INSERT INTO tasks (id, group_id, assigned_to, assigned_type, title, input_text, media_urls_json, status, priority, created_at, updated_at) VALUES (?,?,?,?,?,?,?,?,?,?,?)")
          .bind(tid, gid, tId, tType, (b.text || "مهمة جديدة").slice(0, 60), b.text || "", JSON.stringify(b.media_urls || []), "pending", normPriority(b.priority), now, now).run();

        if (tType === "gemini") {
          await runGeminiTask(env, ctx, gid, tid, b.text || "", t === "LEADER" ? "leader" : "advisor");
        } else {
          await wakeAgent(env, tId, tid, b.text || "New Task");
        }
      }
      return json({ ok: true });
    }

    if (method === "GET" && path === "/api/tasks") {
      await reclaimExpiredLeases(env);
      const { results } = await env.DB.prepare("SELECT * FROM tasks ORDER BY created_at DESC LIMIT 50").all();
      return json({ tasks: results || [] });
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
          .bind(tid, gid, tId, tType, st.title || text.slice(0, 60) || "مهمة قالب", text, JSON.stringify(st.media_urls || []), "pending", normPriority(st.priority), now, now).run();
        created.push(tid);
        if (tType === "gemini") await runGeminiTask(env, ctx, gid, tid, text, "advisor");
        else await wakeAgent(env, tId, tid, st.title || "Blueprint task");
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
      await env.DB.prepare("UPDATE tasks SET assigned_to=?, assigned_type=?, status='pending', lease_until='', retry_count=0, updated_at=? WHERE id=?")
        .bind(tId, tType, nowIso(), taskId).run();
      await env.DB.prepare("INSERT INTO messages (id, group_id, sender_type, sender_label, content_md, media_urls_json, task_id, created_at) VALUES (?,?,?,?,?,?,?,?)")
        .bind(uid("msg"), task.group_id, "system", "إعادة إسناد", `↪️ أعيد إسناد المهمة «${task.title}» إلى ${tId}.`, "[]", taskId, nowIso()).run();
      if (tType === "gemini") await runGeminiTask(env, ctx, task.group_id, taskId, task.input_text, "advisor");
      else await wakeAgent(env, tId, taskId, task.title || "Reassigned task");
      return json({ ok: true, assigned_to: tId, assigned_type: tType });
    }

    return json({ error: "not_found" }, 404);
  }
};
