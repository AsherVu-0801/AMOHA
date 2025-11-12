-- Standard 1: Enable citext extension (one-time)
CREATE EXTENSION IF NOT EXISTS citext;

-- Standard 2: Create ENUMs (for data integrity, prevents typos)
CREATE TYPE progress_status AS ENUM ('not_started','in_progress','completed');
CREATE TYPE content_type AS ENUM ('lecture', 'meditation', 'exercise', 'reflection');
CREATE TYPE verification_type AS ENUM ('email_verify', 'password_reset');
CREATE TYPE ai_message_role AS ENUM ('user', 'assistant');

-- Standard 3: Create auto-update trigger (per spec)
CREATE OR REPLACE FUNCTION set_updated_at() RETURNS trigger AS $$
BEGIN
    NEW.updated_at = now();
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

-- === A. CORE PILLAR (USERS & SECURITY) - 4 TABLES ===

-- 1. USERS Table (anon_id removed per request)
CREATE TABLE IF NOT EXISTS users (
    id BIGSERIAL PRIMARY KEY,
    name TEXT NOT NULL,
    email CITEXT UNIQUE NOT NULL,
    password_hash TEXT NOT NULL,
    tz TEXT DEFAULT 'UTC',
    created_at TIMESTAMPTZ DEFAULT now(),
    updated_at TIMESTAMPTZ DEFAULT now()
);
CREATE TRIGGER trg_users_updated BEFORE UPDATE ON users FOR EACH ROW EXECUTE FUNCTION set_updated_at();

-- 2. AUTH_SESSIONS Table (Standard Refresh Token storage)
CREATE TABLE IF NOT EXISTS auth_sessions (
    id BIGSERIAL PRIMARY KEY,
    user_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    refresh_token_hash TEXT NOT NULL,
    user_agent TEXT,
    ip TEXT,
    expires_at TIMESTAMPTZ NOT NULL,
    created_at TIMESTAMPTZ DEFAULT now()
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_auth_sessions_user_token ON auth_sessions (user_id, refresh_token_hash);

-- 3. USER_VERIFICATIONS Table (Standard email/pass verification)
CREATE TABLE IF NOT EXISTS user_verifications (
    id BIGSERIAL PRIMARY KEY,
    user_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    token_hash TEXT NOT NULL UNIQUE,
    type verification_type NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    used_at TIMESTAMPTZ NULL
);

-- === B. KNOWLEDGE BASE (EDUCATION) - 5 TABLES ===

-- 4. CONTENT Table (Replaces old "lectures" table)
CREATE TABLE IF NOT EXISTS content (
    id BIGSERIAL PRIMARY KEY,
    slug TEXT UNIQUE NOT NULL,
    title TEXT NOT NULL,
    body TEXT,
    type content_type NOT NULL,
    duration_seconds INT,
    is_active BOOLEAN DEFAULT TRUE,
    is_deleted BOOLEAN DEFAULT FALSE, -- Standard: Soft delete
    created_at TIMESTAMPTZ DEFAULT now(),
    updated_at TIMESTAMPTZ DEFAULT now()
);
CREATE TRIGGER trg_content_updated BEFORE UPDATE ON content FOR EACH ROW EXECUTE FUNCTION set_updated_at();
CREATE INDEX IF NOT EXISTS idx_content_type_active ON content (type) WHERE is_active AND NOT is_deleted;

-- 5. STAGES Table (Standard Amoha Spiral Growth)
CREATE TABLE IF NOT EXISTS stages (
    id SERIAL PRIMARY KEY,
    slug TEXT UNIQUE NOT NULL,
    name TEXT NOT NULL,
    seq SMALLINT DEFAULT 0
);

-- 6. CONTENT_STAGE Table (Standard Content-Stage link)
CREATE TABLE IF NOT EXISTS content_stage (
    content_id BIGINT NOT NULL REFERENCES content(id) ON DELETE CASCADE,
    stage_id INT NOT NULL REFERENCES stages(id) ON DELETE CASCADE,
    seq SMALLINT DEFAULT 0,
    PRIMARY KEY (content_id, stage_id)
);

-- 7. TAGS Table (Standard tags: "Bhakti", "Breathing"...)
CREATE TABLE IF NOT EXISTS tags (
    id SERIAL PRIMARY KEY,
    slug TEXT UNIQUE NOT NULL,
    name TEXT NOT NULL
);

-- 8. CONTENT_TAGS Table (Standard Content-Tags link)
CREATE TABLE IF NOT EXISTS content_tags (
    content_id BIGINT NOT NULL REFERENCES content(id) ON DELETE CASCADE,
    tag_id INT NOT NULL REFERENCES tags(id) ON DELETE CASCADE,
    PRIMARY KEY (content_id, tag_id)
);

-- === C. USER JOURNEY (INTERACTION) - 5 TABLES ===

-- 9. LESSON_PROGRESS Table (Standard progress tracking)
CREATE TABLE IF NOT EXISTS lesson_progress (
    user_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    content_id BIGINT NOT NULL REFERENCES content(id) ON DELETE CASCADE,
    status progress_status NOT NULL DEFAULT 'not_started',
    last_at TIMESTAMPTZ DEFAULT now(),
    PRIMARY KEY (user_id, content_id)
);
CREATE INDEX IF NOT EXISTS idx_lesson_progress_user_last ON lesson_progress (user_id, last_at DESC);

-- 10. SESSIONS Table (Standard practice log)
CREATE TABLE IF NOT EXISTS sessions (
    id BIGSERIAL PRIMARY KEY,
    user_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    plan TEXT,
    stress_level SMALLINT CHECK (stress_level >= 0 AND stress_level <= 10),
    content_id BIGINT NULL REFERENCES content(id) ON DELETE SET NULL,
    started_at TIMESTAMPTZ DEFAULT now(),
    finished_at TIMESTAMPTZ NULL
);
CREATE INDEX IF NOT EXISTS idx_sessions_user_started ON sessions (user_id, started_at DESC);

-- 11. FEEDBACK Table (Standard survey)
CREATE TABLE IF NOT EXISTS feedback (
    id BIGSERIAL PRIMARY KEY,
    session_id BIGINT NOT NULL UNIQUE REFERENCES sessions(id) ON DELETE CASCADE,
    mood_before SMALLINT CHECK (mood_before >= 0 AND mood_before <= 10),
    mood_after SMALLINT CHECK (mood_after >= 0 AND mood_after <= 10),
    note TEXT,
    created_at TIMESTAMPTZ DEFAULT now() -- Standard: Added this line
);

-- 12. JOURNAL_ENTRIES Table (Standard personal journal)
CREATE TABLE IF NOT EXISTS journal_entries (
    id BIGSERIAL PRIMARY KEY,
    user_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    title TEXT,
    content TEXT NOT NULL,
    is_deleted BOOLEAN DEFAULT FALSE, -- Standard: Soft delete
    created_at TIMESTAMPTZ DEFAULT now(), -- <-- 100% "STANDARD" FIX APPLIED (TIMESTAMPTZ)
    updated_at TIMESTAMPTZ DEFAULT now()
);
CREATE TRIGGER trg_journal_updated BEFORE UPDATE ON journal_entries FOR EACH ROW EXECUTE FUNCTION set_updated_at();
CREATE INDEX IF NOT EXISTS idx_journal_user_created ON journal_entries (user_id, created_at DESC) WHERE NOT is_deleted;

-- === D. AI MEMORY (AMOHA GUIDE) - 2 TABLES ===

-- 13. AI_CHAT_SESSIONS Table (Standard AI memory)
CREATE TABLE IF NOT EXISTS ai_chat_sessions (
    id BIGSERIAL PRIMARY KEY,
    user_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    title TEXT,
    created_at TIMESTAMPTZ DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_ai_chat_sessions_user ON ai_chat_sessions (user_id, created_at DESC);

-- 14. AI_MESSAGES Table (Standard message log)
CREATE TABLE IF NOT EXISTS ai_messages (
    id BIGSERIAL PRIMARY KEY,
    session_id BIGINT NOT NULL REFERENCES ai_chat_sessions(id) ON DELETE CASCADE,
    role ai_message_role NOT NULL,
    content TEXT,
    created_at TIMESTAMPTZ DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_ai_messages_session ON ai_messages (session_id, created_at ASC);