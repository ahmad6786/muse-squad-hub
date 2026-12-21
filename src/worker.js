import { APP_HTML, MANIFEST_JSON, SW_JS, ICON_SVG, ICON_512_PNG_B64, ICON_192_PNG_B64 } from "./ui.js";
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
          "Urgency": "normal"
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

// ---- Pinned group memory ----
async function groupMemoryPrefix(env, groupId) {
  try {
    const g = await env.DB.prepare("SELECT pinned_memory FROM groups WHERE id = ?").bind(groupId).first();
    const mem = (g?.pinned_memory || "").trim();
    return mem ? `[GROUP MEMORY]\n${mem}\n\n` : "";
  } catch { return ""; }
}

// Auto-retry / failover: reclaim expired in_progress leases.
async function reclaimExpiredLeases(env, filter = {}, ctx = null) {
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
      if (upd.meta.changes) {
        if (t.assigned_type !== "gemini") await wakeAgent(env, t.assigned_to, t.id, t.title || "Retry task");
        pushLater(ctx, notifyTaskEvent(env, t, "lease", `انتهت مهلة المهمة «${t.title}» واتعادت للطابور (محاولة ${retry + 1}/${max})`));
      }
    } else {
      const upd = await env.DB.prepare("UPDATE tasks SET status='failed', lease_until='', updated_at=? WHERE id=? AND status='in_progress' AND lease_until < ?")
        .bind(now, t.id, now).run();
      if (upd.meta.changes) {
        await env.DB.prepare("INSERT INTO messages (id, group_id, sender_type, sender_label, content_md, media_urls_json, task_id, created_at) VALUES (?,?,?,?,?,?,?,?)")
          .bind(uid("msg"), t.group_id, "system", "تنبيه تعطل", `⚠️ المهمة «${t.title}» تعطلت بعد ${max} محاولات إعادة ولم تكتمل. [REASSIGN:${t.id}]`, "[]", t.id, now).run();
        pushLater(ctx, notifyTaskEvent(env, t, "failed", `المهمة «${t.title}» فشلت بعد ${max} محاولات إعادة`));
      }
    }
  }
}

async function runGeminiTask(env, ctx, groupId, taskId, text, capability) {
  ctx.waitUntil((async () => {
    try {
      const memPrefix = await groupMemoryPrefix(env, groupId);
      const out = await callGeminiWithRotation(env, capability, [{ role: "user", parts: [{ text: memPrefix + (text || "") }] }]);
      await env.DB.prepare("UPDATE tasks SET status='done', result_md=?, updated_at=? WHERE id=?").bind(out.text, nowIso(), taskId).run();
      await env.DB.prepare("INSERT INTO messages (id, group_id, sender_type, sender_label, content_md, task_id, created_at) VALUES (?,?,?,?,?,?,?)")
        .bind(uid("msg"), groupId, "gemini", `Gemini (${out.keyLabel})`, out.text, taskId, nowIso()).run();
      const doneTask = await env.DB.prepare("SELECT * FROM tasks WHERE id = ?").bind(taskId).first();
      if (doneTask) await notifyTaskEvent(env, doneTask, "done", `اكتملت مهمة Gemini: ${doneTask.title}`);
    } catch (e) {
      await env.DB.prepare("UPDATE tasks SET status='failed', result_md=?, updated_at=? WHERE id=?").bind(String(e.message), nowIso(), taskId).run();
      const failTask = await env.DB.prepare("SELECT * FROM tasks WHERE id = ?").bind(taskId).first();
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
      await reclaimExpiredLeases(env, { accountId }, ctx);

      const task = await env.DB.prepare("SELECT * FROM tasks WHERE assigned_to = ? AND status = 'pending' ORDER BY priority ASC, created_at ASC LIMIT 1")
        .bind(accountId).first();
      if (!task) return json({ task: null });

      const leaseUntil = new Date(Date.now() + 15 * 60 * 1000).toISOString();
      const upd = await env.DB.prepare("UPDATE tasks SET status = 'in_progress', lease_until = ?, updated_at = ? WHERE id = ? AND status = 'pending'")
        .bind(leaseUntil, now, task.id).run();
      if (!upd.meta.changes) return json({ task: null });

      const memPrefix = await groupMemoryPrefix(env, task.group_id);
      return json({
        task: {
          task_id: task.id,
          group_id: task.group_id,
          title: task.title,
          instructions: memPrefix + task.input_text,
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

      pushLater(ctx, notifyTaskEvent(env, task, "done", `اكتملت المهمة: ${task.title}`));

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
      await reclaimExpiredLeases(env, { groupId: gid }, ctx);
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
      const compareBatchId = b.compare ? uid("cmp") : (b.compare_batch_id || "");
      if (b.compare && targets.length !== 2) return json({ error: "وضع المقارنة محتاج حسابين بالظبط" }, 400);
      for (const t of targets) {
        const [tType, tId] = t === "LEADER" ? [group.leader_type, group.leader_id] : t.split(":");
        const tid = uid("task");
        await env.DB.prepare("INSERT INTO tasks (id, group_id, assigned_to, assigned_type, title, input_text, media_urls_json, status, priority, compare_batch_id, created_at, updated_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)")
          .bind(tid, gid, tId, tType, (b.text || "مهمة جديدة").slice(0, 60), b.text || "", JSON.stringify(b.media_urls || []), "pending", normPriority(b.priority), compareBatchId, now, now).run();

        if (tType === "gemini") {
          await runGeminiTask(env, ctx, gid, tid, b.text || "", t === "LEADER" ? "leader" : "advisor");
        } else {
          await wakeAgent(env, tId, tid, b.text || "New Task");
        }
      }
      return json({ ok: true, compare_batch_id: compareBatchId || undefined });
    }

    if (method === "GET" && path === "/api/tasks") {
      await reclaimExpiredLeases(env, {}, ctx);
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
    const clearMatch = path.match(/^\/api\/groups\/([a-zA-Z0-9_-]+)\/clear-queue$/);
    if (method === "POST" && clearMatch) {
      const gid = clearMatch[1];
      const group = await env.DB.prepare("SELECT id FROM groups WHERE id = ?").bind(gid).first();
      if (!group) return json({ error: "group_not_found" }, 404);
      const upd = await env.DB.prepare(
        "UPDATE tasks SET status='failed', result_md='تم الإلغاء يدوياً بواسطة المستخدم', lease_until='', updated_at=? WHERE group_id=? AND status='pending'"
      ).bind(nowIso(), gid).run();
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
      const judgePrompt = `${memPrefix}انت حكم محايد. قارن بين الحلّين دول لنفس الطلب، اختار الأفضل أو ادمجهم في نسخة نهائية واحدة، واشرح اختيارك باختصار في الأول وبعدين اعرض النسخة النهائية كاملة.\n\nالطلب الأصلي:\n${pair[0].input_text}\n\n--- الحل الأول (${pair[0].assigned_to}) ---\n${pair[0].result_md}\n\n--- الحل الثاني (${pair[1].assigned_to}) ---\n${pair[1].result_md}`;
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
          "User-Agent": "muse-squad-hub",
          "Content-Type": "application/json"
        },
        body: JSON.stringify({ description: b.description || "Muse Squad Hub code export", public: false, files: { [filename]: { content } } })
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) return json({ error: "فشل إنشاء Gist: " + (data.message || ("HTTP " + res.status)) }, 502);
      return json({ ok: true, url: data.html_url || "" });
    }

    return json({ error: "not_found" }, 404);
  }
};
