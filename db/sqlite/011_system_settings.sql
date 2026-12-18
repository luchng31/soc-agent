CREATE TABLE IF NOT EXISTS system_settings (
  id INTEGER PRIMARY KEY CHECK (id = 1),
  auto_investigation INTEGER NOT NULL DEFAULT 0 CHECK (auto_investigation IN (0, 1)),
  agent_auto_run INTEGER NOT NULL DEFAULT 0 CHECK (agent_auto_run IN (0, 1)),
  auto_daily_limit INTEGER NOT NULL DEFAULT 0 CHECK (auto_daily_limit >= 0),
  firewall_mode TEXT NOT NULL DEFAULT 'simulated'
    CHECK (firewall_mode IN ('simulated', 'dry-run', 'iptables')),
  retention_enabled INTEGER NOT NULL DEFAULT 0 CHECK (retention_enabled IN (0, 1)),
  retention_closed_case_days INTEGER NOT NULL DEFAULT 90 CHECK (retention_closed_case_days >= 0),
  retention_tool_error_days INTEGER NOT NULL DEFAULT 30 CHECK (retention_tool_error_days >= 0),
  updated_at TEXT,
  updated_by TEXT
);

INSERT OR IGNORE INTO system_settings (id) VALUES (1);
