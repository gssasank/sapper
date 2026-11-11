-- Plan 005: count checks per attempt, not per set and challenge, so attempts that run at the
-- same time on the same challenge (several lanes) never use up each other's limit.
-- An attempt id is bound to one set and challenge (table attempts), so it alone is the key.
DROP TABLE rate;
CREATE TABLE rate (
  attempt_id TEXT NOT NULL,
  window_start INTEGER NOT NULL,
  count INTEGER NOT NULL,
  PRIMARY KEY (attempt_id, window_start)
);
