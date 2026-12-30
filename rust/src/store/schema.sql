-- Additive tables normally created lazily by the Ruby services.
CREATE TABLE IF NOT EXISTS identities(verifier TEXT PRIMARY KEY, scope TEXT NOT NULL, uid INTEGER, fingerprint TEXT NOT NULL, step TEXT NOT NULL, pending TEXT, boot TEXT, expires INTEGER, confirmed_until INTEGER);
CREATE INDEX IF NOT EXISTS identities_uid_index ON identities(uid);
CREATE INDEX IF NOT EXISTS identities_expires_index ON identities(expires);
CREATE TABLE IF NOT EXISTS used_codes(key TEXT PRIMARY KEY, at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS recovery_codes(verifier TEXT PRIMARY KEY, uid INTEGER NOT NULL, enrollment TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS recovery_codes_uid_index ON recovery_codes(uid);
CREATE TABLE IF NOT EXISTS form_keys(id TEXT PRIMARY KEY, binding TEXT NOT NULL, private_key TEXT NOT NULL, expires INTEGER);
CREATE INDEX IF NOT EXISTS form_keys_by_binding ON form_keys(binding);
CREATE INDEX IF NOT EXISTS form_keys_expires_index ON form_keys(expires);
CREATE TABLE IF NOT EXISTS api_tokens(verifier TEXT PRIMARY KEY, uid INTEGER, fp TEXT NOT NULL, kind TEXT NOT NULL, ip TEXT, expires INTEGER, absolute_expires INTEGER, confirmed_until INTEGER);
CREATE INDEX IF NOT EXISTS api_tokens_uid_index ON api_tokens(uid);
CREATE INDEX IF NOT EXISTS api_tokens_expires_index ON api_tokens(expires);
CREATE TABLE IF NOT EXISTS failed_attempts(scope TEXT NOT NULL, ip TEXT NOT NULL, attempts INTEGER NOT NULL, PRIMARY KEY(scope,ip));
CREATE TABLE IF NOT EXISTS leases(token TEXT PRIMARY KEY, stream INTEGER, ip TEXT, session TEXT NOT NULL, expires INTEGER, generation TEXT, tcp_until REAL, udp_until REAL);
CREATE INDEX IF NOT EXISTS leases_stream_ip_index ON leases(stream,ip);
CREATE TABLE IF NOT EXISTS access_sources(key TEXT PRIMARY KEY, entries TEXT NOT NULL DEFAULT '[]', status TEXT, version TEXT, updated_at INTEGER, refresh_at INTEGER DEFAULT 0, expires_at INTEGER DEFAULT 0, added INTEGER DEFAULT 0, removed INTEGER DEFAULT 0, count INTEGER DEFAULT 0);
CREATE TABLE IF NOT EXISTS nginx_errors(at INTEGER NOT NULL,severity TEXT NOT NULL,category TEXT NOT NULL,occurrences INTEGER NOT NULL,PRIMARY KEY(at,severity,category));
CREATE TABLE IF NOT EXISTS http_hours(at INTEGER NOT NULL,scope TEXT NOT NULL,requests INTEGER NOT NULL DEFAULT 0,client_errors INTEGER NOT NULL DEFAULT 0,server_errors INTEGER NOT NULL DEFAULT 0,bytes INTEGER NOT NULL DEFAULT 0,received INTEGER NOT NULL DEFAULT 0,PRIMARY KEY(at,scope));
