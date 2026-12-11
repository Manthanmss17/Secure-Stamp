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
    security_violations INTEGER NOT NULL DEFAULT 0,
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

-- ============================================================================
-- Digital Document Fingerprinting & Forensic Backtracking Tables
-- ============================================================================

CREATE TABLE IF NOT EXISTS public.document_fingerprints (
    fingerprint_id TEXT PRIMARY KEY,
    batch_id TEXT NOT NULL UNIQUE,
    job_id TEXT NOT NULL REFERENCES public.print_jobs(job_id) ON DELETE RESTRICT,
    fingerprint_hash TEXT NOT NULL,
    payload_version INTEGER NOT NULL DEFAULT 1,
    watermark_version INTEGER NOT NULL DEFAULT 1,
    canonical_payload JSONB NOT NULL,
    pdf_sha256 TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    status TEXT NOT NULL DEFAULT 'active'
);

CREATE TABLE IF NOT EXISTS public.print_batches (
    batch_id TEXT PRIMARY KEY,
    job_id TEXT NOT NULL REFERENCES public.print_jobs(job_id) ON DELETE RESTRICT,
    fingerprint_id TEXT NOT NULL REFERENCES public.document_fingerprints(fingerprint_id) ON DELETE RESTRICT,
    printer_id TEXT DEFAULT '',
    operator_id TEXT DEFAULT '',
    copies_requested INTEGER NOT NULL DEFAULT 1,
    copies_confirmed INTEGER,
    attempt_count INTEGER NOT NULL DEFAULT 1,
    submitted_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    completed_at TIMESTAMPTZ,
    batch_status TEXT NOT NULL DEFAULT 'pending'
);

CREATE TABLE IF NOT EXISTS public.print_batch_attempts (
    attempt_id TEXT PRIMARY KEY,
    batch_id TEXT NOT NULL REFERENCES public.print_batches(batch_id) ON DELETE RESTRICT,
    job_id TEXT NOT NULL REFERENCES public.print_jobs(job_id) ON DELETE RESTRICT,
    fingerprint_id TEXT NOT NULL REFERENCES public.document_fingerprints(fingerprint_id) ON DELETE RESTRICT,
    attempt_number INTEGER NOT NULL DEFAULT 1,
    printer_id TEXT DEFAULT '',
    operator_id TEXT DEFAULT '',
    attempt_status TEXT NOT NULL DEFAULT 'started',
    error_detail TEXT DEFAULT '',
    attempted_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS public.forensic_investigations (
    investigation_id TEXT PRIMARY KEY,
    uploaded_file_reference TEXT NOT NULL,
    original_filename TEXT NOT NULL,
    file_type TEXT NOT NULL,
    page_count INTEGER NOT NULL DEFAULT 1,
    matched_fingerprint_id TEXT REFERENCES public.document_fingerprints(fingerprint_id) ON DELETE RESTRICT,
    matched_batch_id TEXT REFERENCES public.print_batches(batch_id) ON DELETE RESTRICT,
    verification_status TEXT NOT NULL,
    confidence_score DOUBLE PRECISION NOT NULL DEFAULT 0.0,
    investigator_id TEXT NOT NULL,
    report_payload JSONB NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS public.forensic_evidence (
    evidence_id TEXT PRIMARY KEY,
    investigation_id TEXT NOT NULL REFERENCES public.forensic_investigations(investigation_id) ON DELETE RESTRICT,
    layer_type TEXT NOT NULL,
    extraction_status TEXT NOT NULL,
    recovered_payload_hash TEXT DEFAULT '',
    evidence_metadata JSONB NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_document_fingerprints_job_id
    ON public.document_fingerprints (job_id);

CREATE INDEX IF NOT EXISTS idx_document_fingerprints_hash
    ON public.document_fingerprints (fingerprint_hash);

CREATE INDEX IF NOT EXISTS idx_print_batches_job_id
    ON public.print_batches (job_id, submitted_at DESC);

CREATE INDEX IF NOT EXISTS idx_print_batches_fingerprint_id
    ON public.print_batches (fingerprint_id);

CREATE INDEX IF NOT EXISTS idx_print_batch_attempts_batch_id
    ON public.print_batch_attempts (batch_id, attempt_number);

CREATE INDEX IF NOT EXISTS idx_forensic_investigations_created_at
    ON public.forensic_investigations (created_at DESC);

CREATE INDEX IF NOT EXISTS idx_forensic_investigations_status
    ON public.forensic_investigations (verification_status);

CREATE INDEX IF NOT EXISTS idx_forensic_evidence_investigation_id
    ON public.forensic_evidence (investigation_id);

-- Enforce Row Level Security (service_role backend retains full access; anon/public blocked)
ALTER TABLE public.document_fingerprints ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.print_batches ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.print_batch_attempts ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.forensic_investigations ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.forensic_evidence ENABLE ROW LEVEL SECURITY;

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_policies WHERE tablename = 'document_fingerprints' AND policyname = 'service_role_all_document_fingerprints') THEN
        CREATE POLICY service_role_all_document_fingerprints ON public.document_fingerprints FOR ALL TO service_role USING (true) WITH CHECK (true);
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_policies WHERE tablename = 'print_batches' AND policyname = 'service_role_all_print_batches') THEN
        CREATE POLICY service_role_all_print_batches ON public.print_batches FOR ALL TO service_role USING (true) WITH CHECK (true);
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_policies WHERE tablename = 'print_batch_attempts' AND policyname = 'service_role_all_print_batch_attempts') THEN
        CREATE POLICY service_role_all_print_batch_attempts ON public.print_batch_attempts FOR ALL TO service_role USING (true) WITH CHECK (true);
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_policies WHERE tablename = 'forensic_investigations' AND policyname = 'service_role_all_forensic_investigations') THEN
        CREATE POLICY service_role_all_forensic_investigations ON public.forensic_investigations FOR ALL TO service_role USING (true) WITH CHECK (true);
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_policies WHERE tablename = 'forensic_evidence' AND policyname = 'service_role_all_forensic_evidence') THEN
        CREATE POLICY service_role_all_forensic_evidence ON public.forensic_evidence FOR ALL TO service_role USING (true) WITH CHECK (true);
    END IF;
END $$;

-- ============================================================================
-- COE Paper Pattern Blueprints & Cloud Presets
-- ============================================================================

CREATE TABLE IF NOT EXISTS public.paper_blueprints (
    pattern_id TEXT PRIMARY KEY,
    subject TEXT NOT NULL DEFAULT 'General',
    name TEXT NOT NULL,
    exam_type TEXT NOT NULL DEFAULT 'CUSTOM',
    is_system_preset BOOLEAN DEFAULT FALSE,
    blueprint_json JSONB NOT NULL,
    pattern_hash TEXT NOT NULL,
    created_by TEXT DEFAULT 'COE-CHIEF',
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

ALTER TABLE public.print_jobs
    ADD COLUMN IF NOT EXISTS blueprint_json JSONB;

ALTER TABLE public.print_jobs
    ADD COLUMN IF NOT EXISTS selected_qids_lock JSONB;

ALTER TABLE public.print_jobs
    ADD COLUMN IF NOT EXISTS locked_batch_id TEXT;

ALTER TABLE public.print_jobs
    ADD COLUMN IF NOT EXISTS copies_confirmed INTEGER NOT NULL DEFAULT 0;

ALTER TABLE public.print_operators
    ADD COLUMN IF NOT EXISTS security_violations INTEGER NOT NULL DEFAULT 0;

CREATE INDEX IF NOT EXISTS idx_paper_blueprints_subject
    ON public.paper_blueprints (subject, updated_at DESC);

ALTER TABLE public.paper_blueprints DISABLE ROW LEVEL SECURITY;

-- ============================================================================
-- Question-Level Distributed Geometric Fingerprints Migration
-- ============================================================================

CREATE TABLE IF NOT EXISTS public.question_fingerprints (
    question_fingerprint_id TEXT PRIMARY KEY,
    document_fingerprint_id TEXT NOT NULL REFERENCES public.document_fingerprints(fingerprint_id) ON DELETE RESTRICT,
    batch_id TEXT NOT NULL REFERENCES public.print_batches(batch_id) ON DELETE RESTRICT,
    job_id TEXT NOT NULL REFERENCES public.print_jobs(job_id) ON DELETE RESTRICT,
    exam_id TEXT NOT NULL DEFAULT '',
    question_id TEXT NOT NULL,
    question_label TEXT NOT NULL DEFAULT '',
    question_sequence INTEGER NOT NULL DEFAULT 1,
    printer_id TEXT DEFAULT '',
    fingerprint_version INTEGER NOT NULL DEFAULT 4,
    fingerprint_hash TEXT NOT NULL,
    canonical_payload JSONB NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    status TEXT NOT NULL DEFAULT 'active'
);

ALTER TABLE public.forensic_investigations
    ADD COLUMN IF NOT EXISTS matched_question_id TEXT;

ALTER TABLE public.forensic_investigations
    ADD COLUMN IF NOT EXISTS matched_question_fingerprint_id TEXT;

CREATE INDEX IF NOT EXISTS idx_question_fingerprints_batch_seq
    ON public.question_fingerprints (batch_id, question_sequence);

CREATE INDEX IF NOT EXISTS idx_question_fingerprints_doc_fp
    ON public.question_fingerprints (document_fingerprint_id);

CREATE INDEX IF NOT EXISTS idx_question_fingerprints_job_qid
    ON public.question_fingerprints (job_id, question_id);

ALTER TABLE public.question_fingerprints ENABLE ROW LEVEL SECURITY;

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_policies WHERE tablename = 'question_fingerprints' AND policyname = 'service_role_all_question_fingerprints') THEN
        CREATE POLICY service_role_all_question_fingerprints ON public.question_fingerprints FOR ALL TO service_role USING (true) WITH CHECK (true);
    END IF;
END $$;

-- Refresh PostgREST schema cache immediately
NOTIFY pgrst, 'reload schema';
