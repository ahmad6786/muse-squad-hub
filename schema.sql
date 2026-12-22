CREATE TABLE IF NOT EXISTS agent_accounts (
  id TEXT PRIMARY KEY,
  provider TEXT NOT NULL CHECK (provider IN ('muse', 'instinct', 'local_cli', 'claude_cloud')),
  label TEXT NOT NULL,
  role_template TEXT DEFAULT '', -- '' = no job yet, assign/change later
  custom_prompt TEXT DEFAULT '',
  api_key_hash TEXT NOT NULL,
  ping_version INTEGER NOT NULL DEFAULT 1,
  wake_email TEXT DEFAULT '',
  local_tool TEXT DEFAULT '',
  trigger_url TEXT DEFAULT '',
  last_seen TEXT DEFAULT '',
  fallback_agent_id TEXT DEFAULT '',
  last_ping_at TEXT DEFAULT '',
  link_mode TEXT NOT NULL DEFAULT 'execute_scope' CHECK (link_mode IN ('execute_scope', 'notify_only')),
  owner_name TEXT DEFAULT '',
  scope_status TEXT NOT NULL DEFAULT 'pending_samples',
  scope_samples_json TEXT DEFAULT '[]',
  approved_scope_json TEXT DEFAULT '[]',
  scope_approved_at TEXT DEFAULT '',
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS gemini_keys (
  id TEXT PRIMARY KEY,
  label TEXT NOT NULL,
  api_key TEXT NOT NULL,
  capabilities_json TEXT NOT NULL DEFAULT '["voice","advisor","vision"]',
  model_map_json TEXT NOT NULL DEFAULT '{"voice":"gemini-helium","advisor":"gemini-helium","vision":"gemini-helium","image_gen":"gemini-2.5-flash-image","video_gen":"gemini-omni-1.2-flash","leader":"gemini-helium"}',
  status TEXT NOT NULL DEFAULT 'active',
  last_error TEXT DEFAULT '',
  requests_today INTEGER NOT NULL DEFAULT 0,
  est_tokens_today INTEGER NOT NULL DEFAULT 0,
  last_reset_date TEXT DEFAULT '',
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS groups (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  category TEXT NOT NULL DEFAULT 'coding',
  leader_type TEXT NOT NULL DEFAULT 'muse',
  leader_id TEXT NOT NULL,
  advisor_type TEXT DEFAULT '',
  advisor_id TEXT DEFAULT '',
  leader_job TEXT DEFAULT '',
  advisor_job TEXT DEFAULT '',
  pinned_memory TEXT DEFAULT '',
  pipeline_mode INTEGER NOT NULL DEFAULT 0,
  max_auto_loops INTEGER NOT NULL DEFAULT 2,
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS group_members (
  id TEXT PRIMARY KEY,
  group_id TEXT NOT NULL,
  member_type TEXT NOT NULL CHECK (member_type IN ('muse', 'instinct', 'gemini', 'local_cli', 'claude_cloud', 'openai')),
  member_id TEXT NOT NULL,
  role_label TEXT NOT NULL,
  role_prompt TEXT DEFAULT '',
  job_template TEXT DEFAULT '',
  FOREIGN KEY (group_id) REFERENCES groups(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS tasks (
  id TEXT PRIMARY KEY,
  group_id TEXT NOT NULL,
  parent_task_id TEXT DEFAULT '',
  target_ids_json TEXT DEFAULT '[]',
  assigned_to TEXT NOT NULL,
  assigned_type TEXT NOT NULL DEFAULT 'muse',
  title TEXT NOT NULL,
  input_text TEXT NOT NULL,
  media_urls_json TEXT DEFAULT '[]',
  status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'in_progress', 'done', 'failed')),
  result_md TEXT DEFAULT '',
  output_files_json TEXT DEFAULT '[]',
  lease_until TEXT DEFAULT '',
  priority INTEGER NOT NULL DEFAULT 2,
  compare_batch_id TEXT DEFAULT '',
  retry_count INTEGER NOT NULL DEFAULT 0,
  max_retries INTEGER NOT NULL DEFAULT 2,
  idempotency_key TEXT DEFAULT '',
  thread_id TEXT DEFAULT '',
  pipeline_stage TEXT DEFAULT '',
  pipeline_round INTEGER NOT NULL DEFAULT 0,
  duration_ms INTEGER DEFAULT 0,
  claimed_at TEXT DEFAULT '',
  waiting_approval_at TEXT DEFAULT '',
  waiting_reason TEXT DEFAULT '',
  stall_notified_at TEXT DEFAULT '',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS messages (
  id TEXT PRIMARY KEY,
  group_id TEXT NOT NULL,
  sender_type TEXT NOT NULL,
  sender_label TEXT NOT NULL,
  content_md TEXT NOT NULL,
  media_urls_json TEXT DEFAULT '[]',
  task_id TEXT DEFAULT '',
  thread_id TEXT DEFAULT '',
  is_starred INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_tasks_assigned_status ON tasks(assigned_to, status);
CREATE INDEX IF NOT EXISTS idx_tasks_group ON tasks(group_id, created_at);
CREATE INDEX IF NOT EXISTS idx_messages_group ON messages(group_id, created_at);

CREATE TABLE IF NOT EXISTS blueprints (
  id TEXT PRIMARY KEY,
  group_id TEXT NOT NULL,
  name TEXT NOT NULL,
  steps_json TEXT NOT NULL,
  created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_blueprints_group ON blueprints(group_id, created_at);
CREATE INDEX IF NOT EXISTS idx_tasks_priority ON tasks(assigned_to, status, priority, created_at);

CREATE TABLE IF NOT EXISTS media_files (
  key TEXT PRIMARY KEY,
  content_type TEXT NOT NULL,
  data_b64 TEXT NOT NULL,
  size_bytes INTEGER NOT NULL,
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS push_subscriptions (
  id TEXT PRIMARY KEY,
  endpoint TEXT UNIQUE NOT NULL,
  p256dh TEXT NOT NULL,
  auth TEXT NOT NULL,
  created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_tasks_compare ON tasks(compare_batch_id);

-- OpenAI-compatible providers (OpenRouter / Groq / GitHub Models / Mistral /
-- Ollama / Cloudflare Workers AI). api_key stays server-side, never returned.
CREATE TABLE IF NOT EXISTS openai_providers (
  id TEXT PRIMARY KEY,
  label TEXT,
  preset TEXT DEFAULT '',
  base_url TEXT DEFAULT '',
  api_key TEXT DEFAULT '',
  model_name TEXT DEFAULT '',
  capabilities_json TEXT DEFAULT '[]',
  status TEXT DEFAULT 'active',
  created_at TEXT
);

-- Conversation threads inside a group (messages/tasks carry thread_id).
CREATE TABLE IF NOT EXISTS threads (
  id TEXT PRIMARY KEY,
  group_id TEXT,
  title TEXT DEFAULT '',
  created_at TEXT
);

CREATE INDEX IF NOT EXISTS idx_threads_group ON threads(group_id, created_at);
CREATE INDEX IF NOT EXISTS idx_messages_thread ON messages(group_id, thread_id, created_at);
CREATE INDEX IF NOT EXISTS idx_tasks_thread ON tasks(group_id, thread_id, created_at);

-- Scheduled tasks (run by the Worker cron trigger every 15 minutes).
CREATE TABLE IF NOT EXISTS scheduled_tasks (
  id TEXT PRIMARY KEY,
  group_id TEXT,
  prompt TEXT,
  cron_label TEXT DEFAULT '',
  next_run_at TEXT DEFAULT '',
  enabled INTEGER DEFAULT 1,
  created_at TEXT
);

CREATE INDEX IF NOT EXISTS idx_scheduled_due ON scheduled_tasks(enabled, next_run_at);
CREATE INDEX IF NOT EXISTS idx_messages_starred ON messages(is_starred, created_at);

-- Connection test result per account/key/provider (automatic on first
-- link + manual re-test). detail never contains keys/secrets.
CREATE TABLE IF NOT EXISTS connection_tests (
  id TEXT PRIMARY KEY,
  kind TEXT NOT NULL CHECK (kind IN ('agent', 'gemini', 'provider')),
  target_id TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'waiting' CHECK (status IN ('waiting', 'testing', 'ok', 'no_reply', 'failed')),
  detail TEXT DEFAULT '',
  task_id TEXT DEFAULT '',
  sent_at TEXT DEFAULT '',
  done_at TEXT DEFAULT '',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  UNIQUE(kind, target_id)
);


-- Group role/job assignment acknowledgements: when a member is put in a
-- group as leader/advisor/worker with a job (or removed / job changed),
-- the hub sends a marked system task with that role/job prompt and the
-- member replies; status flips waiting -> acked so Ahmad sees ✅.
CREATE TABLE IF NOT EXISTS group_role_acks (
  id TEXT PRIMARY KEY,
  group_id TEXT NOT NULL,
  member_type TEXT NOT NULL,
  member_id TEXT NOT NULL,
  group_role TEXT NOT NULL DEFAULT 'worker',
  job_template TEXT DEFAULT '',
  status TEXT NOT NULL DEFAULT 'waiting' CHECK (status IN ('waiting', 'acked', 'failed', 'superseded')),
  task_id TEXT DEFAULT '',
  detail TEXT DEFAULT '',
  sent_at TEXT DEFAULT '',
  acked_at TEXT DEFAULT '',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_group_role_acks_group ON group_role_acks(group_id, created_at);
CREATE INDEX IF NOT EXISTS idx_group_role_acks_member ON group_role_acks(member_id, created_at);


-- Dynamic domain-ownership verification challenges (e.g. /verify-han/ or
-- /.well-known/muse-verify.txt) editable from Settings UI without redeploying.
CREATE TABLE IF NOT EXISTS ownership_challenges (
  id TEXT PRIMARY KEY,
  path TEXT UNIQUE NOT NULL,
  token_text TEXT NOT NULL,
  note TEXT DEFAULT '',
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS signing_keys (
  role TEXT PRIMARY KEY,
  key_id TEXT NOT NULL,
  public_key_pem TEXT NOT NULL,
  private_key_pkcs8_b64 TEXT DEFAULT '',
  created_at TEXT NOT NULL
);
