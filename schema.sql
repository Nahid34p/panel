-- NS TEAM — D1 schema (schema_version = 1). Apply with: wrangler d1 execute nsteam-db --remote --file=schema.sql
-- Money columns are integer units: 1 BDT = 10000 units.
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS rate_limits (k TEXT PRIMARY KEY, n INTEGER NOT NULL, reset_at INTEGER NOT NULL);

CREATE TABLE IF NOT EXISTS users (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  tg_id TEXT NOT NULL UNIQUE,
  name TEXT NOT NULL, username TEXT, photo_file_id TEXT,
  ref_code TEXT NOT NULL UNIQUE,
  premium INTEGER NOT NULL DEFAULT 0 CHECK (premium IN (0,1)),
  blocked INTEGER NOT NULL DEFAULT 0 CHECK (blocked IN (0,1)),
  block_reason TEXT, blocked_at INTEGER,
  created_at INTEGER NOT NULL, last_seen INTEGER
);
CREATE INDEX IF NOT EXISTS idx_users_last_seen ON users(last_seen);

CREATE TABLE IF NOT EXISTS user_sessions (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER NOT NULL REFERENCES users(id),
  token_hash TEXT NOT NULL UNIQUE, csrf TEXT NOT NULL,
  created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL,
  revoked INTEGER NOT NULL DEFAULT 0, ip TEXT
);
CREATE INDEX IF NOT EXISTS idx_sessions_user ON user_sessions(user_id);

CREATE TABLE IF NOT EXISTS login_codes (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  tg_id TEXT NOT NULL, code_hash TEXT NOT NULL,
  expires_at INTEGER NOT NULL, attempts INTEGER NOT NULL DEFAULT 0,
  used INTEGER NOT NULL DEFAULT 0, created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_login_codes_tg ON login_codes(tg_id, used);

CREATE TABLE IF NOT EXISTS services (
  id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL UNIQUE,
  active INTEGER NOT NULL DEFAULT 1, created_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS number_ranges (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL UNIQUE);
CREATE TABLE IF NOT EXISTS service_range_rates (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  service_id INTEGER NOT NULL REFERENCES services(id),
  range_id INTEGER NOT NULL REFERENCES number_ranges(id),
  normal_rate INTEGER NOT NULL DEFAULT 0 CHECK (normal_rate >= 0),
  premium_rate INTEGER NOT NULL DEFAULT 0 CHECK (premium_rate >= 0),
  active INTEGER NOT NULL DEFAULT 1,
  UNIQUE (service_id, range_id)
);

CREATE TABLE IF NOT EXISTS number_assignments (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER NOT NULL REFERENCES users(id),
  service_id INTEGER NOT NULL REFERENCES services(id),
  range_id INTEGER NOT NULL REFERENCES number_ranges(id),
  country_code TEXT NOT NULL, country_name TEXT NOT NULL,
  status TEXT NOT NULL CHECK (status IN ('active','changed','expired','cancelled')),
  created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL, ended_at INTEGER
);
-- one active assignment per user (prevents double assignment races)
CREATE UNIQUE INDEX IF NOT EXISTS uq_one_active_assignment ON number_assignments(user_id) WHERE status = 'active';
CREATE INDEX IF NOT EXISTS idx_assign_expiry ON number_assignments(status, expires_at);

CREATE TABLE IF NOT EXISTS numbers (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  number TEXT NOT NULL,
  service_id INTEGER NOT NULL REFERENCES services(id),
  range_id INTEGER NOT NULL REFERENCES number_ranges(id),
  country_code TEXT NOT NULL, country_name TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'available' CHECK (status IN ('available','assigned','used')),
  assignment_id INTEGER REFERENCES number_assignments(id),
  user_id INTEGER REFERENCES users(id),
  created_at INTEGER NOT NULL,
  UNIQUE (number, service_id, country_code, range_id)   -- duplicate = all four fields match
);
CREATE INDEX IF NOT EXISTS idx_numbers_pick ON numbers(service_id, range_id, country_code, status);
CREATE INDEX IF NOT EXISTS idx_numbers_number ON numbers(number);
CREATE INDEX IF NOT EXISTS idx_numbers_assignment ON numbers(assignment_id);

CREATE TABLE IF NOT EXISTS authorized_events (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  api_id INTEGER NOT NULL, event_id TEXT NOT NULL,
  number_id INTEGER NOT NULL REFERENCES numbers(id),
  user_id INTEGER NOT NULL REFERENCES users(id),
  rate INTEGER NOT NULL, message_hash TEXT NOT NULL,
  event_ts INTEGER NOT NULL, created_at INTEGER NOT NULL,
  UNIQUE (api_id, event_id)                              -- duplicate event protection
);
CREATE TABLE IF NOT EXISTS messages (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  assignment_id INTEGER NOT NULL REFERENCES number_assignments(id),
  user_id INTEGER NOT NULL REFERENCES users(id),
  number TEXT NOT NULL, message TEXT NOT NULL,
  country_code TEXT NOT NULL, country_name TEXT NOT NULL, created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_messages_asg ON messages(assignment_id, id);

CREATE TABLE IF NOT EXISTS traffic_records (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER NOT NULL REFERENCES users(id),
  day TEXT NOT NULL,                                     -- YYYY-MM-DD, Asia/Dhaka
  service_id INTEGER NOT NULL, api_id INTEGER NOT NULL, event_id TEXT NOT NULL, created_at INTEGER NOT NULL,
  UNIQUE (api_id, event_id)
);
CREATE INDEX IF NOT EXISTS idx_traffic_day_user ON traffic_records(day, user_id);

CREATE TABLE IF NOT EXISTS balances (
  user_id INTEGER PRIMARY KEY REFERENCES users(id),
  notification_balance INTEGER NOT NULL DEFAULT 0 CHECK (notification_balance >= 0),
  referral_balance INTEGER NOT NULL DEFAULT 0 CHECK (referral_balance >= 0),
  held INTEGER NOT NULL DEFAULT 0 CHECK (held >= 0)
);
CREATE TABLE IF NOT EXISTS transactions (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER NOT NULL REFERENCES users(id),
  type TEXT NOT NULL CHECK (type IN ('notification','referral_commission','withdraw_hold','withdraw_release','withdraw_paid')),
  amount INTEGER NOT NULL, rate INTEGER, ref TEXT, related_user_id INTEGER,
  created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_tx_user ON transactions(user_id, id);
CREATE INDEX IF NOT EXISTS idx_tx_time ON transactions(type, created_at);

CREATE TABLE IF NOT EXISTS referrals (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  referrer_id INTEGER NOT NULL REFERENCES users(id),
  referred_id INTEGER NOT NULL UNIQUE REFERENCES users(id), -- one attribution per user
  created_at INTEGER NOT NULL, CHECK (referrer_id != referred_id)
);
CREATE INDEX IF NOT EXISTS idx_referrals_referrer ON referrals(referrer_id);
CREATE TABLE IF NOT EXISTS referral_commissions (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  referrer_id INTEGER NOT NULL REFERENCES users(id),
  referred_id INTEGER NOT NULL REFERENCES users(id),
  ref TEXT NOT NULL, amount INTEGER NOT NULL, pct REAL NOT NULL, created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_refcom_referrer ON referral_commissions(referrer_id, id);

CREATE TABLE IF NOT EXISTS payment_methods (
  id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL,
  active INTEGER NOT NULL DEFAULT 1, logo TEXT, logo_mime TEXT,
  sort INTEGER NOT NULL DEFAULT 0, created_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS withdrawals (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER NOT NULL REFERENCES users(id),
  method_id INTEGER NOT NULL REFERENCES payment_methods(id),
  method_name TEXT NOT NULL, account TEXT NOT NULL,
  amount INTEGER NOT NULL CHECK (amount > 0),
  status TEXT NOT NULL CHECK (status IN ('pending','approved','rejected')),
  created_at INTEGER NOT NULL, decided_by INTEGER, decided_at INTEGER
);
CREATE INDEX IF NOT EXISTS idx_wd_status ON withdrawals(status, id);
CREATE INDEX IF NOT EXISTS idx_wd_user ON withdrawals(user_id, id);

CREATE TABLE IF NOT EXISTS api_configs (
  id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL,
  config TEXT NOT NULL DEFAULT '{}', enabled INTEGER NOT NULL DEFAULT 0, created_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS api_secrets (api_id INTEGER PRIMARY KEY, data TEXT NOT NULL);   -- AES-GCM encrypted; never exported in backups
CREATE TABLE IF NOT EXISTS api_logs (
  id INTEGER PRIMARY KEY AUTOINCREMENT, api_id INTEGER NOT NULL,
  status TEXT NOT NULL, detail TEXT, created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_api_logs ON api_logs(api_id, id);

CREATE TABLE IF NOT EXISTS admin_users (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER NOT NULL UNIQUE REFERENCES users(id),
  active INTEGER NOT NULL DEFAULT 1, created_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS admin_permissions (
  admin_id INTEGER NOT NULL REFERENCES admin_users(id), perm TEXT NOT NULL, PRIMARY KEY (admin_id, perm)
);
CREATE TABLE IF NOT EXISTS admin_activity_logs (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  admin_user_id INTEGER NOT NULL REFERENCES users(id),
  action TEXT NOT NULL, target TEXT, details TEXT, ip TEXT, created_at INTEGER NOT NULL
);
