-- Guard initial schema. PostgreSQL 14+.
-- Every table is tenant-scoped by guild_id where applicable.

CREATE EXTENSION IF NOT EXISTS pgcrypto;

-- ---------------------------------------------------------------- identity --
CREATE TABLE users (
    id            BIGINT PRIMARY KEY,
    username      TEXT NOT NULL,
    global_name   TEXT,
    avatar        TEXT,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE guilds (
    id             BIGINT PRIMARY KEY,
    name           TEXT NOT NULL,
    icon           TEXT,
    owner_id       BIGINT,
    member_count   INTEGER NOT NULL DEFAULT 0,
    bot_joined_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at     TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Cached Discord guild list per dashboard user, from the OAuth `guilds` scope.
CREATE TABLE user_guilds (
    user_id      BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    guild_id     BIGINT NOT NULL,
    name         TEXT NOT NULL,
    icon         TEXT,
    owner        BOOLEAN NOT NULL DEFAULT FALSE,
    permissions  BIGINT NOT NULL DEFAULT 0,
    bot_present  BOOLEAN NOT NULL DEFAULT FALSE,
    updated_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (user_id, guild_id)
);
CREATE INDEX user_guilds_guild_idx ON user_guilds (guild_id);

CREATE TABLE guild_settings (
    guild_id          BIGINT PRIMARY KEY REFERENCES guilds(id) ON DELETE CASCADE,
    log_channel_id    BIGINT,
    alert_channel_id  BIGINT,
    timezone          TEXT NOT NULL DEFAULT 'UTC',
    locale            TEXT NOT NULL DEFAULT 'en',
    retention_days    INTEGER NOT NULL DEFAULT 90,
    accent_color      TEXT NOT NULL DEFAULT 'signal',
    notifications     JSONB NOT NULL DEFAULT '{}'::jsonb,
    updated_at        TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE security_policies (
    guild_id    BIGINT NOT NULL REFERENCES guilds(id) ON DELETE CASCADE,
    policy_key  TEXT NOT NULL,
    enabled     BOOLEAN NOT NULL DEFAULT TRUE,
    config      JSONB NOT NULL DEFAULT '{}'::jsonb,
    updated_by  BIGINT,
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (guild_id, policy_key)
);

CREATE TABLE trusted_admins (
    guild_id    BIGINT NOT NULL REFERENCES guilds(id) ON DELETE CASCADE,
    user_id     BIGINT NOT NULL,
    added_by    BIGINT,
    note        TEXT NOT NULL DEFAULT '',
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (guild_id, user_id)
);

CREATE TABLE protected_resources (
    guild_id    BIGINT NOT NULL REFERENCES guilds(id) ON DELETE CASCADE,
    kind        TEXT NOT NULL CHECK (kind IN ('role', 'channel', 'category', 'webhook')),
    target_id   BIGINT NOT NULL,
    label       TEXT NOT NULL DEFAULT '',
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (guild_id, kind, target_id)
);

CREATE TABLE guild_exemptions (
    guild_id    BIGINT NOT NULL REFERENCES guilds(id) ON DELETE CASCADE,
    kind        TEXT NOT NULL CHECK (kind IN ('role', 'channel')),
    target_id   BIGINT NOT NULL,
    systems     TEXT[] NOT NULL DEFAULT '{}',
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (guild_id, kind, target_id)
);

CREATE TABLE guild_counters (
    guild_id  BIGINT NOT NULL REFERENCES guilds(id) ON DELETE CASCADE,
    name      TEXT NOT NULL,
    value     BIGINT NOT NULL DEFAULT 0,
    PRIMARY KEY (guild_id, name)
);

CREATE TABLE member_snapshots (
    guild_id            BIGINT NOT NULL REFERENCES guilds(id) ON DELETE CASCADE,
    user_id             BIGINT NOT NULL,
    username            TEXT NOT NULL,
    display_name        TEXT,
    account_created_at  TIMESTAMPTZ,
    joined_at           TIMESTAMPTZ NOT NULL DEFAULT now(),
    risk_score          INTEGER NOT NULL DEFAULT 0,
    risk_band           TEXT NOT NULL DEFAULT 'low',
    last_seen_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (guild_id, user_id)
);
CREATE INDEX member_snapshots_username_idx ON member_snapshots (guild_id, lower(username));

-- -------------------------------------------------------------- moderation --
CREATE TABLE moderation_cases (
    id                UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    guild_id          BIGINT NOT NULL REFERENCES guilds(id) ON DELETE CASCADE,
    case_number       INTEGER NOT NULL,
    target_id         BIGINT NOT NULL,
    target_username   TEXT,
    moderator_id      BIGINT NOT NULL,
    action            TEXT NOT NULL,
    reason            TEXT NOT NULL DEFAULT '',
    duration_seconds  BIGINT,
    evidence          JSONB NOT NULL DEFAULT '[]'::jsonb,
    previous_offenses INTEGER NOT NULL DEFAULT 0,
    status            TEXT NOT NULL DEFAULT 'open'
                      CHECK (status IN ('open', 'resolved', 'appealed', 'overturned', 'expired')),
    expires_at        TIMESTAMPTZ,
    created_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (guild_id, case_number)
);
CREATE INDEX moderation_cases_guild_time_idx ON moderation_cases (guild_id, created_at DESC);
CREATE INDEX moderation_cases_target_idx ON moderation_cases (guild_id, target_id);
CREATE INDEX moderation_cases_status_idx ON moderation_cases (guild_id, status);

CREATE TABLE case_notes (
    id          BIGSERIAL PRIMARY KEY,
    case_id     UUID NOT NULL REFERENCES moderation_cases(id) ON DELETE CASCADE,
    author_id   BIGINT NOT NULL,
    content     TEXT NOT NULL,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX case_notes_case_idx ON case_notes (case_id, created_at);

CREATE TABLE appeals (
    id           UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    guild_id     BIGINT NOT NULL REFERENCES guilds(id) ON DELETE CASCADE,
    case_id      UUID REFERENCES moderation_cases(id) ON DELETE SET NULL,
    user_id      BIGINT NOT NULL,
    username     TEXT,
    reason       TEXT NOT NULL,
    status       TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'accepted', 'denied')),
    resolution   TEXT,
    resolved_by  BIGINT,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    resolved_at  TIMESTAMPTZ
);
CREATE INDEX appeals_guild_time_idx ON appeals (guild_id, created_at DESC);

-- --------------------------------------------------------------- incidents --
CREATE TABLE incidents (
    id                UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    guild_id          BIGINT NOT NULL REFERENCES guilds(id) ON DELETE CASCADE,
    category          TEXT NOT NULL,
    title             TEXT NOT NULL,
    summary           TEXT NOT NULL DEFAULT '',
    severity          TEXT NOT NULL DEFAULT 'medium',
    confidence        REAL NOT NULL DEFAULT 0,
    risk_score        INTEGER NOT NULL DEFAULT 0,
    status            TEXT NOT NULL DEFAULT 'open'
                      CHECK (status IN ('open', 'investigating', 'contained', 'resolved', 'false_positive')),
    assigned_to       BIGINT,
    resolution_notes  TEXT,
    detection_count   INTEGER NOT NULL DEFAULT 0,
    affected_users    INTEGER NOT NULL DEFAULT 0,
    started_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
    ended_at          TIMESTAMPTZ,
    metadata          JSONB NOT NULL DEFAULT '{}'::jsonb
);
CREATE INDEX incidents_guild_time_idx ON incidents (guild_id, started_at DESC);
CREATE INDEX incidents_guild_status_idx ON incidents (guild_id, status);
CREATE INDEX incidents_guild_category_idx ON incidents (guild_id, category, started_at DESC);

CREATE TABLE security_events (
    id           UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    guild_id     BIGINT NOT NULL REFERENCES guilds(id) ON DELETE CASCADE,
    category     TEXT NOT NULL,
    event_type   TEXT NOT NULL,
    severity     TEXT NOT NULL DEFAULT 'info',
    user_id      BIGINT,
    actor_id     BIGINT,
    channel_id   BIGINT,
    message      TEXT NOT NULL DEFAULT '',
    incident_id  UUID REFERENCES incidents(id) ON DELETE SET NULL,
    payload      JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX security_events_guild_time_idx ON security_events (guild_id, created_at DESC);
CREATE INDEX security_events_guild_category_idx ON security_events (guild_id, category, created_at DESC);
CREATE INDEX security_events_guild_type_idx ON security_events (guild_id, event_type, created_at DESC);
CREATE INDEX security_events_user_idx ON security_events (guild_id, user_id, created_at DESC);
CREATE INDEX security_events_incident_idx ON security_events (incident_id);

CREATE TABLE threat_detections (
    id                  UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    guild_id            BIGINT NOT NULL REFERENCES guilds(id) ON DELETE CASCADE,
    incident_id         UUID REFERENCES incidents(id) ON DELETE SET NULL,
    category            TEXT NOT NULL,
    kind                TEXT NOT NULL,
    title               TEXT NOT NULL,
    reason              TEXT NOT NULL,
    severity            TEXT NOT NULL DEFAULT 'medium',
    confidence          REAL NOT NULL DEFAULT 0,
    risk_score          INTEGER NOT NULL DEFAULT 0,
    evidence            JSONB NOT NULL DEFAULT '[]'::jsonb,
    recommended         JSONB NOT NULL DEFAULT '[]'::jsonb,
    execution_status    TEXT NOT NULL DEFAULT 'pending'
                        CHECK (execution_status IN ('pending', 'executed', 'partial', 'failed', 'suppressed', 'review')),
    blocked             BOOLEAN NOT NULL DEFAULT FALSE,
    user_id             BIGINT,
    channel_id          BIGINT,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX threat_detections_guild_time_idx ON threat_detections (guild_id, created_at DESC);
CREATE INDEX threat_detections_guild_category_idx ON threat_detections (guild_id, category, created_at DESC);
CREATE INDEX threat_detections_incident_idx ON threat_detections (incident_id);
CREATE INDEX threat_detections_user_idx ON threat_detections (guild_id, user_id, created_at DESC);

CREATE TABLE incident_actions (
    id           BIGSERIAL PRIMARY KEY,
    incident_id  UUID NOT NULL REFERENCES incidents(id) ON DELETE CASCADE,
    actor_id     BIGINT,
    kind         TEXT NOT NULL CHECK (kind IN ('automated', 'administrator', 'system')),
    action       TEXT NOT NULL,
    detail       TEXT NOT NULL DEFAULT '',
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX incident_actions_incident_idx ON incident_actions (incident_id, created_at);

-- ------------------------------------------------------------- verification --
CREATE TABLE verification_records (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    guild_id        BIGINT NOT NULL REFERENCES guilds(id) ON DELETE CASCADE,
    user_id         BIGINT NOT NULL,
    username        TEXT,
    method          TEXT NOT NULL DEFAULT 'button',
    status          TEXT NOT NULL DEFAULT 'pending'
                    CHECK (status IN ('pending', 'verified', 'failed', 'expired', 'escalated')),
    attempts        INTEGER NOT NULL DEFAULT 0,
    challenge_hash  TEXT,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    completed_at    TIMESTAMPTZ,
    expires_at      TIMESTAMPTZ
);
CREATE INDEX verification_records_guild_time_idx ON verification_records (guild_id, created_at DESC);
CREATE INDEX verification_records_user_idx ON verification_records (guild_id, user_id, created_at DESC);
CREATE INDEX verification_records_pending_idx ON verification_records (guild_id, status) WHERE status = 'pending';

-- --------------------------------------------------------------- automation --
CREATE TABLE automations (
    id                UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    guild_id          BIGINT NOT NULL REFERENCES guilds(id) ON DELETE CASCADE,
    name              TEXT NOT NULL,
    description       TEXT NOT NULL DEFAULT '',
    enabled           BOOLEAN NOT NULL DEFAULT TRUE,
    priority          INTEGER NOT NULL DEFAULT 100,
    cooldown_seconds  BIGINT NOT NULL DEFAULT 0,
    trigger           JSONB NOT NULL,
    definition        JSONB NOT NULL,
    created_by        BIGINT,
    created_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at        TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX automations_guild_idx ON automations (guild_id, priority, created_at);

CREATE TABLE automation_executions (
    id                UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    automation_id     UUID NOT NULL REFERENCES automations(id) ON DELETE CASCADE,
    guild_id          BIGINT NOT NULL REFERENCES guilds(id) ON DELETE CASCADE,
    status            TEXT NOT NULL DEFAULT 'success' CHECK (status IN ('success', 'partial', 'failed', 'skipped', 'dry_run')),
    dry_run           BOOLEAN NOT NULL DEFAULT FALSE,
    trigger_event_id  UUID,
    result            JSONB NOT NULL DEFAULT '{}'::jsonb,
    error             TEXT,
    duration_ms       INTEGER NOT NULL DEFAULT 0,
    created_at        TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX automation_executions_guild_time_idx ON automation_executions (guild_id, created_at DESC);
CREATE INDEX automation_executions_automation_idx ON automation_executions (automation_id, created_at DESC);

-- ------------------------------------------------------- sessions & billing --
CREATE TABLE dashboard_sessions (
    token_hash    TEXT PRIMARY KEY,
    user_id       BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    csrf_token    TEXT NOT NULL,
    ip            TEXT,
    user_agent    TEXT,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_seen_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at    TIMESTAMPTZ NOT NULL
);
CREATE INDEX dashboard_sessions_user_idx ON dashboard_sessions (user_id);
CREATE INDEX dashboard_sessions_expires_idx ON dashboard_sessions (expires_at);

CREATE TABLE notifications (
    id          UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    guild_id    BIGINT REFERENCES guilds(id) ON DELETE CASCADE,
    user_id     BIGINT,
    kind        TEXT NOT NULL DEFAULT 'info',
    title       TEXT NOT NULL,
    body        TEXT NOT NULL DEFAULT '',
    read_at     TIMESTAMPTZ,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX notifications_user_idx ON notifications (user_id, created_at DESC);

CREATE TABLE subscriptions (
    guild_id             BIGINT PRIMARY KEY REFERENCES guilds(id) ON DELETE CASCADE,
    plan                 TEXT NOT NULL DEFAULT 'free' CHECK (plan IN ('free', 'pro', 'enterprise')),
    status               TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'past_due', 'canceled')),
    current_period_end   TIMESTAMPTZ,
    updated_at           TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- ------------------------------------------------------ intel & audit trail --
CREATE TABLE threat_intel (
    id           BIGSERIAL PRIMARY KEY,
    indicator    TEXT NOT NULL,
    kind         TEXT NOT NULL CHECK (kind IN ('domain', 'url', 'hash', 'pattern')),
    source       TEXT NOT NULL DEFAULT 'manual',
    severity     TEXT NOT NULL DEFAULT 'high',
    description  TEXT NOT NULL DEFAULT '',
    expires_at   TIMESTAMPTZ,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (indicator, source)
);
CREATE INDEX threat_intel_indicator_idx ON threat_intel (indicator);

CREATE TABLE audit_logs (
    id          BIGSERIAL PRIMARY KEY,
    guild_id    BIGINT,
    actor_id    BIGINT,
    action      TEXT NOT NULL,
    target      TEXT,
    ip          TEXT,
    metadata    JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX audit_logs_guild_time_idx ON audit_logs (guild_id, created_at DESC);
CREATE INDEX audit_logs_actor_idx ON audit_logs (actor_id, created_at DESC);

-- --------------------------------------------------- service heartbeats --
CREATE TABLE service_heartbeats (
    name        TEXT PRIMARY KEY,
    detail      JSONB NOT NULL DEFAULT '{}'::jsonb,
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at  TIMESTAMPTZ
);
