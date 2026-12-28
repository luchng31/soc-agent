-- Normalize only the legacy ``executing`` status to ``contained``.
-- The full workflow (new -> triaged -> investigating -> verifying ->
-- awaiting_approval / needs_human -> contained -> closed) is preserved across
-- restarts.  Idempotent: safe to run on every startup.
UPDATE cases SET status = 'contained'
  WHERE status = 'executing';
