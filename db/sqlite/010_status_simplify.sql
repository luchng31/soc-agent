-- Collapse the legacy case lifecycle into the five canonical stages.
-- Canonical: new -> investigating -> awaiting_approval -> contained -> closed.
-- Idempotent: safe to run on every startup.
UPDATE cases SET status = 'investigating'
  WHERE status IN ('triaged', 'verifying', 'needs_human');
UPDATE cases SET status = 'contained'
  WHERE status = 'executing';
