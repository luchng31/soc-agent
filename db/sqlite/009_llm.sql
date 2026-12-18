-- SOC-Agent LLM analysis configuration (SQLite mirror)
-- One-row mutable settings table backing the panel "模型配置" page.
-- api_key is stored as configured for this local lab deployment; every HTTP
-- response masks it.  Saves are whole-row upserts with blank api_key meaning
-- "keep the stored value".
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS llm_config (
  id INTEGER PRIMARY KEY CHECK (id = 1),
  base_url TEXT NOT NULL DEFAULT '',
  api_key TEXT NOT NULL DEFAULT '',
  model TEXT NOT NULL DEFAULT '',
  user_agent TEXT NOT NULL DEFAULT 'soc-agent-bare/0.2',
  temperature REAL NOT NULL DEFAULT 0.2
    CHECK (temperature >= 0 AND temperature <= 2),
  max_tokens INTEGER NOT NULL DEFAULT 2048 CHECK (max_tokens >= 1),
  timeout_seconds INTEGER NOT NULL DEFAULT 60
    CHECK (timeout_seconds >= 1 AND timeout_seconds <= 300),
  json_mode INTEGER NOT NULL DEFAULT 1 CHECK (json_mode IN (0, 1)),
  analysis_mode TEXT NOT NULL DEFAULT 'auto'
    CHECK (analysis_mode IN ('auto', 'simulated', 'llm')),
  enabled INTEGER NOT NULL DEFAULT 0 CHECK (enabled IN (0, 1)),
  updated_at TEXT,
  updated_by TEXT
);

INSERT OR IGNORE INTO llm_config (id) VALUES (1);
