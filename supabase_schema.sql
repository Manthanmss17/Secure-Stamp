-- Project SecureStamp — Cloud Schema for Multi-Machine Synchronization
-- Run this idempotent script in your Supabase Project SQL Editor.

CREATE TABLE IF NOT EXISTS public.print_operators (
    id TEXT PRIMARY KEY,
    username TEXT UNIQUE NOT NULL,
    full_name TEXT NOT NULL,
    password_hash TEXT NOT NULL,
    encrypted_sk TEXT,
    kdf_salt TEXT,
    kdf_nonce TEXT,
    active BOOLEAN DEFAULT TRUE,
    created_at TIMESTAMPTZ DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS public.print_jobs (
    job_id TEXT PRIMARY KEY,
    exam_title TEXT NOT NULL,
    topics JSONB NOT NULL,
    total_questions INTEGER NOT NULL,
    difficulty_quota JSONB NOT NULL,
    copies INTEGER NOT NULL DEFAULT 1,
    operator_note TEXT DEFAULT '',
    assigned_operator TEXT,
    status TEXT NOT NULL DEFAULT 'pending',
    signature TEXT NOT NULL,
    created_at TIMESTAMPTZ DEFAULT NOW(),
    completed_at TIMESTAMPTZ
);

CREATE TABLE IF NOT EXISTS public.audit_logs (
    id BIGSERIAL PRIMARY KEY,
    event_type TEXT NOT NULL,
    job_id TEXT,
    actor TEXT,
    details JSONB NOT NULL,
    entry_hash TEXT NOT NULL,
    prev_hash TEXT NOT NULL,
    created_at TIMESTAMPTZ DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_print_jobs_operator_status
    ON public.print_jobs (assigned_operator, status);

CREATE INDEX IF NOT EXISTS idx_audit_logs_created_at
    ON public.audit_logs (created_at DESC);

CREATE INDEX IF NOT EXISTS idx_audit_logs_entry_hash
    ON public.audit_logs (entry_hash);

-- Disable RLS to match public.questions for server-key backend access
ALTER TABLE public.print_operators DISABLE ROW LEVEL SECURITY;
ALTER TABLE public.print_jobs DISABLE ROW LEVEL SECURITY;
ALTER TABLE public.audit_logs DISABLE ROW LEVEL SECURITY;

-- Refresh PostgREST schema cache immediately
NOTIFY pgrst, 'reload schema';
