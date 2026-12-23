CREATE SCHEMA IF NOT EXISTS ybf_bff_v1;
CREATE TABLE IF NOT EXISTS ybf_bff_v1.transactions (
  realm text NOT NULL, state bytea NOT NULL, proof bytea NOT NULL,
  until_at timestamptz NOT NULL, sealed bytea NOT NULL,
  PRIMARY KEY(realm,state), CHECK(octet_length(sealed) BETWEEN 1 AND 524288)
);
CREATE INDEX IF NOT EXISTS bff_tx_expiry ON ybf_bff_v1.transactions(realm,until_at);
CREATE TABLE IF NOT EXISTS ybf_bff_v1.sessions (
  realm text NOT NULL, logical bytea NOT NULL, sid bytea NOT NULL,
  generation bigint NOT NULL CHECK(generation>0), csrf bytea NOT NULL,
  absolute_at timestamptz NOT NULL, idle_at timestamptz NOT NULL,
  access_at timestamptz NOT NULL, rotated_at timestamptz NOT NULL,
  sealed bytea NOT NULL CHECK(octet_length(sealed) BETWEEN 1 AND 524288),
  PRIMARY KEY(realm,logical)
);
CREATE INDEX IF NOT EXISTS bff_session_expiry ON ybf_bff_v1.sessions(realm,least(absolute_at,idle_at,access_at));
CREATE TABLE IF NOT EXISTS ybf_bff_v1.handles (
  realm text NOT NULL, sid bytea NOT NULL, logical bytea NOT NULL,
  PRIMARY KEY(realm,sid), FOREIGN KEY(realm,logical)
    REFERENCES ybf_bff_v1.sessions(realm,logical) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS bff_handles_logical ON ybf_bff_v1.handles(realm,logical);

-- Optional additive federation schema. Historical sessions are not backfilled.
CREATE TABLE IF NOT EXISTS ybf_bff_v1.federated_links (
  realm text NOT NULL, logical bytea NOT NULL, profile bytea NOT NULL,
  provider_sid bytea NOT NULL, subject_key bytea NOT NULL, client_id text NOT NULL,
  revocable boolean NOT NULL DEFAULT true,
  PRIMARY KEY(realm,logical), FOREIGN KEY(realm,logical)
    REFERENCES ybf_bff_v1.sessions(realm,logical) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS bff_federated_sid
  ON ybf_bff_v1.federated_links(realm,profile,provider_sid);
CREATE TABLE IF NOT EXISTS ybf_bff_v1.federated_closed (
  realm text NOT NULL, profile bytea NOT NULL, provider_sid bytea NOT NULL,
  PRIMARY KEY(realm,profile,provider_sid)
);
CREATE TABLE IF NOT EXISTS ybf_bff_v1.federated_events (
  realm text NOT NULL, profile bytea NOT NULL, event_id bytea NOT NULL,
  provider_sid bytea NOT NULL, subject_key bytea NOT NULL,
  PRIMARY KEY(realm,profile,event_id)
);
CREATE TABLE IF NOT EXISTS ybf_bff_v1.federated_realms (
  realm text PRIMARY KEY, key_check bytea NOT NULL
);
