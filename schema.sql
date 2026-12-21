CREATE TABLE IF NOT EXISTS agent_accounts (
  id TEXT PRIMARY KEY,
  provider TEXT NOT NULL CHECK (provider IN ('muse', 'instinct')),
  label TEXT NOT NULL,
  role_template TEXT DEFAULT 'core_dev',
  custom_prompt TEXT DEFAULT '',
  api_key_hash TEXT NOT NULL,
  ping_version INTEGER NOT NULL DEFAULT 1,
  wake_email TEXT DEFAULT '',
  last_seen TEXT DEFAULT '',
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
  pinned_memory TEXT DEFAULT '',
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS group_members (
  id TEXT PRIMARY KEY,
  group_id TEXT NOT NULL,
  member_type TEXT NOT NULL CHECK (member_type IN ('muse', 'instinct', 'gemini')),
  member_id TEXT NOT NULL,
  role_label TEXT NOT NULL,
  role_prompt TEXT DEFAULT '',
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
