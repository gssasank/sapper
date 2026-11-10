-- Sapper flag checker schema. No table ever holds a flag.

-- SHA-256 (hex) of each challenge's normalised flag.
CREATE TABLE hashes (
  set_name TEXT NOT NULL,
  challenge TEXT NOT NULL,
  sha256 TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  PRIMARY KEY (set_name, challenge)
);

-- One receipt per check. fingerprint = SHA-256 of set, challenge, attempt id and the
-- candidate's hash, used only to reject a reused request_id with a changed payload.
CREATE TABLE checks (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  request_id TEXT UNIQUE,
  checked_at TEXT NOT NULL,
  set_name TEXT NOT NULL,
  challenge TEXT NOT NULL,
  attempt_id TEXT NOT NULL,
  correct INTEGER NOT NULL,
  fingerprint TEXT NOT NULL
);
CREATE INDEX checks_attempt ON checks (attempt_id, id);

-- An attempt id is bound to the first set and challenge it is used with.
CREATE TABLE attempts (
  attempt_id TEXT PRIMARY KEY,
  set_name TEXT NOT NULL,
  challenge TEXT NOT NULL,
  created_at TEXT NOT NULL
);

-- Checks per set and challenge in fixed one-minute windows (window_start in ms since epoch).
CREATE TABLE rate (
  set_name TEXT NOT NULL,
  challenge TEXT NOT NULL,
  window_start INTEGER NOT NULL,
  count INTEGER NOT NULL,
  PRIMARY KEY (set_name, challenge, window_start)
);
