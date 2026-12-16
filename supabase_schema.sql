-- Project SecureStamp — Cloud Schema for Multi-Machine Synchronization
-- Run this idempotent script in your Supabase Project SQL Editor.

CREATE TABLE IF NOT EXISTS public.questions (
    qid BIGINT PRIMARY KEY,
    topic TEXT NOT NULL,
    difficulty TEXT NOT NULL,
    kem_ct TEXT NOT NULL,
    nonce TEXT NOT NULL,
    aes_ct TEXT NOT NULL,
    algo TEXT DEFAULT 'ML-KEM-768+AES-256-GCM',
    aad_version INTEGER NOT NULL DEFAULT 1,
    question_type TEXT NOT NULL DEFAULT 'standard',
    envelopes JSONB,
    created_at TIMESTAMPTZ DEFAULT NOW()
);

ALTER TABLE public.questions ADD COLUMN IF NOT EXISTS question_type TEXT NOT NULL DEFAULT 'standard';
ALTER TABLE public.questions ADD COLUMN IF NOT EXISTS envelopes JSONB;

CREATE TABLE IF NOT EXISTS public.print_stations (
    station_id TEXT PRIMARY KEY,
    operator_username TEXT NOT NULL,
    key_id TEXT NOT NULL UNIQUE,
    mlkem_public_key_b64 TEXT NOT NULL,
    algo TEXT NOT NULL DEFAULT 'ML-KEM-768+AES-256-GCM',
    status TEXT NOT NULL DEFAULT 'ACTIVE',
    enrolled_by TEXT NOT NULL DEFAULT 'COE',
    enrolled_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    revoked_at TIMESTAMPTZ
);

CREATE TABLE IF NOT EXISTS public.question_envelopes (
    qid BIGINT NOT NULL,
    station_id TEXT NOT NULL,
    key_id TEXT NOT NULL,
    kem_ct TEXT NOT NULL,
    wrapped_dek_nonce TEXT NOT NULL,
    wrapped_dek_ct TEXT NOT NULL,
    algo TEXT NOT NULL DEFAULT 'ML-KEM-768+AES-256-GCM',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (qid, station_id)
);

ALTER TABLE public.print_stations ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.question_envelopes ENABLE ROW LEVEL SECURITY;
REVOKE ALL ON TABLE public.print_stations FROM anon, authenticated;
REVOKE ALL ON TABLE public.question_envelopes FROM anon, authenticated;

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_policies WHERE tablename = 'print_stations' AND policyname = 'service_role_all_print_stations') THEN
        CREATE POLICY service_role_all_print_stations ON public.print_stations FOR ALL TO service_role USING (true) WITH CHECK (true);
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_policies WHERE tablename = 'question_envelopes' AND policyname = 'service_role_all_question_envelopes') THEN
        CREATE POLICY service_role_all_question_envelopes ON public.question_envelopes FOR ALL TO service_role USING (true) WITH CHECK (true);
    END IF;
END $$;

CREATE TABLE IF NOT EXISTS public.print_operators (
    id TEXT PRIMARY KEY,
    username TEXT UNIQUE NOT NULL,
    full_name TEXT NOT NULL,
    password_hash TEXT NOT NULL,
    encrypted_sk TEXT,
    kdf_salt TEXT,
    kdf_nonce TEXT,
    kdf_meta JSONB,
    active BOOLEAN DEFAULT TRUE,
    security_violations INTEGER NOT NULL DEFAULT 0,
    token_version INTEGER NOT NULL DEFAULT 1,
    must_change_password BOOLEAN NOT NULL DEFAULT FALSE,
    is_pilot BOOLEAN NOT NULL DEFAULT FALSE,
    last_login TIMESTAMPTZ,
    created_at TIMESTAMPTZ DEFAULT NOW()
);
ALTER TABLE public.print_operators ADD COLUMN IF NOT EXISTS token_version INTEGER NOT NULL DEFAULT 1;
ALTER TABLE public.print_operators ADD COLUMN IF NOT EXISTS must_change_password BOOLEAN NOT NULL DEFAULT FALSE;
ALTER TABLE public.print_operators ADD COLUMN IF NOT EXISTS is_pilot BOOLEAN NOT NULL DEFAULT FALSE;
ALTER TABLE public.print_operators ADD COLUMN IF NOT EXISTS last_login TIMESTAMPTZ;

CREATE TABLE IF NOT EXISTS public.print_jobs (
    job_id TEXT PRIMARY KEY,
    exam_title TEXT NOT NULL,
    topics JSONB NOT NULL,
    total_questions INTEGER NOT NULL,
    difficulty_quota JSONB NOT NULL,
    copies INTEGER NOT NULL DEFAULT 1,
    paper_size TEXT DEFAULT 'A4',
    operator_note TEXT DEFAULT '',
    assigned_operator TEXT,
    status TEXT NOT NULL DEFAULT 'pending',
    signature TEXT NOT NULL,
    signature_alg TEXT DEFAULT 'Ed25519',
    provisioned_by TEXT,
    not_before TIMESTAMPTZ,
    exp TIMESTAMPTZ,
    blueprint_json JSONB,
    pattern_id TEXT,
    pattern_hash TEXT,
    selected_qids_lock JSONB,
    selected_qids_lock_digest TEXT,
    locked_batch_id TEXT,
    copies_confirmed INTEGER NOT NULL DEFAULT 0,
    idempotency_key TEXT UNIQUE,
    created_at TIMESTAMPTZ DEFAULT NOW(),
    completed_at TIMESTAMPTZ
);

CREATE TABLE IF NOT EXISTS public.audit_logs (
    id BIGSERIAL PRIMARY KEY,
    seq BIGINT,
    event_type TEXT NOT NULL,
    job_id TEXT,
    actor TEXT,
    details JSONB NOT NULL,
    entry_hash TEXT NOT NULL,
    prev_hash TEXT NOT NULL,
    entry_hmac TEXT,
    created_at TIMESTAMPTZ DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_print_jobs_operator_status
    ON public.print_jobs (assigned_operator, status);

CREATE INDEX IF NOT EXISTS idx_audit_logs_created_at
    ON public.audit_logs (created_at DESC);

CREATE INDEX IF NOT EXISTS idx_audit_logs_entry_hash
    ON public.audit_logs (entry_hash);

-- Enforce Row Level Security (service_role backend retains full access; anon/authenticated blocked)
ALTER TABLE public.questions ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.print_operators ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.print_jobs ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.audit_logs ENABLE ROW LEVEL SECURITY;

REVOKE ALL ON TABLE public.questions FROM anon, authenticated;
REVOKE ALL ON TABLE public.print_operators FROM anon, authenticated;
REVOKE ALL ON TABLE public.print_jobs FROM anon, authenticated;
REVOKE ALL ON TABLE public.audit_logs FROM anon, authenticated;

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_policies WHERE tablename = 'questions' AND policyname = 'service_role_all_questions') THEN
        CREATE POLICY service_role_all_questions ON public.questions FOR ALL TO service_role USING (true) WITH CHECK (true);
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_policies WHERE tablename = 'print_operators' AND policyname = 'service_role_all_print_operators') THEN
        CREATE POLICY service_role_all_print_operators ON public.print_operators FOR ALL TO service_role USING (true) WITH CHECK (true);
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_policies WHERE tablename = 'print_jobs' AND policyname = 'service_role_all_print_jobs') THEN
        CREATE POLICY service_role_all_print_jobs ON public.print_jobs FOR ALL TO service_role USING (true) WITH CHECK (true);
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_policies WHERE tablename = 'audit_logs' AND policyname = 'service_role_all_audit_logs') THEN
        CREATE POLICY service_role_all_audit_logs ON public.audit_logs FOR ALL TO service_role USING (true) WITH CHECK (true);
    END IF;
END $$;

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

ALTER TABLE public.paper_blueprints ENABLE ROW LEVEL SECURITY;
REVOKE ALL ON TABLE public.paper_blueprints FROM anon, authenticated;

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_policies WHERE tablename = 'paper_blueprints' AND policyname = 'service_role_all_paper_blueprints') THEN
        CREATE POLICY service_role_all_paper_blueprints ON public.paper_blueprints FOR ALL TO service_role USING (true) WITH CHECK (true);
    END IF;
END $$;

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

-- ============================================================================
-- Institute Admin Portal: Zero-Trust Governance, Access Control & Watchtower
-- ============================================================================

CREATE TABLE IF NOT EXISTS public.institute_users (
    user_id TEXT PRIMARY KEY,
    username TEXT UNIQUE NOT NULL,
    full_name TEXT NOT NULL DEFAULT '',
    role TEXT NOT NULL,
    department_code TEXT DEFAULT '',
    password_hash TEXT NOT NULL,
    is_active BOOLEAN NOT NULL DEFAULT TRUE,
    access_valid_from TIMESTAMPTZ,
    access_valid_until TIMESTAMPTZ,
    token_version INTEGER NOT NULL DEFAULT 1,
    must_change_password BOOLEAN NOT NULL DEFAULT FALSE,
    is_pilot BOOLEAN NOT NULL DEFAULT FALSE,
    last_login TIMESTAMPTZ,
    created_by TEXT DEFAULT 'SYSTEM',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
ALTER TABLE public.institute_users ADD COLUMN IF NOT EXISTS must_change_password BOOLEAN NOT NULL DEFAULT FALSE;
ALTER TABLE public.institute_users ADD COLUMN IF NOT EXISTS is_pilot BOOLEAN NOT NULL DEFAULT FALSE;
ALTER TABLE public.institute_users ADD COLUMN IF NOT EXISTS last_login TIMESTAMPTZ;

CREATE TABLE IF NOT EXISTS public.departments (
    dept_code TEXT PRIMARY KEY,
    dept_name TEXT NOT NULL,
    is_active BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

INSERT INTO public.departments (dept_code, dept_name, is_active) VALUES
    ('FE', 'First Year Engineering', TRUE),
    ('IT', 'Information Technology', TRUE),
    ('COMPS', 'Computer Engineering', TRUE),
    ('AIDS', 'Artificial Intelligence & Data Science', TRUE),
    ('EXTC', 'Electronics & Telecommunication Engineering', TRUE)
ON CONFLICT (dept_code) DO NOTHING;

CREATE TABLE IF NOT EXISTS public.teacher_subject_assignments (
    id TEXT PRIMARY KEY,
    username TEXT NOT NULL,
    dept_code TEXT NOT NULL,
    subject_name TEXT NOT NULL,
    semester TEXT DEFAULT '',
    assigned_by TEXT DEFAULT 'INSTITUTE_ADMIN',
    is_active BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (username, dept_code, semester, subject_name)
);

CREATE TABLE IF NOT EXISTS public.system_controls (
    control_key TEXT PRIMARY KEY,
    control_value TEXT NOT NULL,
    updated_by TEXT DEFAULT 'SYSTEM',
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

INSERT INTO public.system_controls (control_key, control_value, updated_by) VALUES
    ('EMERGENCY_PRINT_FREEZE', 'false', 'SYSTEM')
ON CONFLICT (control_key) DO NOTHING;

CREATE INDEX IF NOT EXISTS idx_institute_users_role_active
    ON public.institute_users (role, is_active);

CREATE INDEX IF NOT EXISTS idx_teacher_assignments_user
    ON public.teacher_subject_assignments (username, is_active);

ALTER TABLE public.institute_users ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.departments ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.teacher_subject_assignments ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.system_controls ENABLE ROW LEVEL SECURITY;

REVOKE ALL ON TABLE public.institute_users FROM anon, authenticated;
REVOKE ALL ON TABLE public.departments FROM anon, authenticated;
REVOKE ALL ON TABLE public.teacher_subject_assignments FROM anon, authenticated;
REVOKE ALL ON TABLE public.system_controls FROM anon, authenticated;

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_policies WHERE tablename = 'institute_users' AND policyname = 'service_role_all_institute_users') THEN
        CREATE POLICY service_role_all_institute_users ON public.institute_users FOR ALL TO service_role USING (true) WITH CHECK (true);
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_policies WHERE tablename = 'departments' AND policyname = 'service_role_all_departments') THEN
        CREATE POLICY service_role_all_departments ON public.departments FOR ALL TO service_role USING (true) WITH CHECK (true);
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_policies WHERE tablename = 'teacher_subject_assignments' AND policyname = 'service_role_all_teacher_subject_assignments') THEN
        CREATE POLICY service_role_all_teacher_subject_assignments ON public.teacher_subject_assignments FOR ALL TO service_role USING (true) WITH CHECK (true);
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_policies WHERE tablename = 'system_controls' AND policyname = 'service_role_all_system_controls') THEN
        CREATE POLICY service_role_all_system_controls ON public.system_controls FOR ALL TO service_role USING (true) WITH CHECK (true);
    END IF;
END $$;

CREATE TABLE IF NOT EXISTS public.department_subjects (
    id TEXT PRIMARY KEY,
    dept_code TEXT NOT NULL,
    year_label TEXT NOT NULL,
    semester TEXT NOT NULL,
    subject_code TEXT,
    subject_name TEXT NOT NULL,
    is_active BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (dept_code, semester, subject_name)
);

CREATE INDEX IF NOT EXISTS idx_dept_subjects_dept_sem
    ON public.department_subjects (dept_code, semester, is_active);

ALTER TABLE public.department_subjects ENABLE ROW LEVEL SECURITY;
REVOKE ALL ON TABLE public.department_subjects FROM anon, authenticated;

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_policies WHERE tablename = 'department_subjects' AND policyname = 'service_role_all_department_subjects') THEN
        CREATE POLICY service_role_all_department_subjects ON public.department_subjects FOR ALL TO service_role USING (true) WITH CHECK (true);
    END IF;
END $$;

INSERT INTO public.department_subjects (id, dept_code, year_label, semester, subject_code, subject_name, is_active) VALUES
    ('SUBJ-FE-S1-EM1', 'FE', 'FE', 'Sem I', 'FEC101', 'Engineering Mathematics I', TRUE),
    ('SUBJ-FE-S1-EP1', 'FE', 'FE', 'Sem I', 'FEC102', 'Engineering Physics I', TRUE),
    ('SUBJ-FE-S1-EC1', 'FE', 'FE', 'Sem I', 'FEC103', 'Engineering Chemistry I', TRUE),
    ('SUBJ-FE-S1-EME', 'FE', 'FE', 'Sem I', 'FEC104', 'Engineering Mechanics', TRUE),
    ('SUBJ-FE-S1-BEE', 'FE', 'FE', 'Sem I', 'FEC105', 'Basic Electrical Engineering', TRUE),
    ('SUBJ-FE-S2-EM2', 'FE', 'FE', 'Sem II', 'FEC201', 'Engineering Mathematics II', TRUE),
    ('SUBJ-FE-S2-EP2', 'FE', 'FE', 'Sem II', 'FEC202', 'Engineering Physics II', TRUE),
    ('SUBJ-FE-S2-EC2', 'FE', 'FE', 'Sem II', 'FEC203', 'Engineering Chemistry II', TRUE),
    ('SUBJ-FE-S2-CPR', 'FE', 'FE', 'Sem II', 'FEC204', 'C Programming', TRUE),
    ('SUBJ-IT-S3-DSA', 'IT', 'SE', 'Sem III', 'ITC302', 'Data Structures & Analysis', TRUE),
    ('SUBJ-IT-S3-DBM', 'IT', 'SE', 'Sem III', 'ITC303', 'Database Management System', TRUE),
    ('SUBJ-IT-S4-OPS', 'IT', 'SE', 'Sem IV', 'ITC403', 'Operating Systems', TRUE),
    ('SUBJ-IT-S4-CNT', 'IT', 'SE', 'Sem IV', 'ITC404', 'Computer Networks', TRUE),
    ('SUBJ-IT-S5-SWE', 'IT', 'TE', 'Sem V', 'ITC502', 'Software Engineering', TRUE),
    ('SUBJ-IT-S5-DMB', 'IT', 'TE', 'Sem V', 'ITC503', 'Data Mining & Business Intelligence', TRUE),
    ('SUBJ-IT-S6-DSC', 'IT', 'TE', 'Sem VI', 'ITC601', 'Distributed Computing', TRUE),
    ('SUBJ-IT-S6-CLC', 'IT', 'TE', 'Sem VI', 'ITC603', 'Cloud Computing', TRUE),
    ('SUBJ-IT-S7-BDA', 'IT', 'BE', 'Sem VII', 'ITC701', 'Big Data Analytics', TRUE),
    ('SUBJ-IT-S7-CYS', 'IT', 'BE', 'Sem VII', 'ITC702', 'Cyber Security', TRUE),
    ('SUBJ-IT-S8-INR', 'IT', 'BE', 'Sem VIII', 'ITC801', 'Information Retrieval', TRUE),
    ('SUBJ-IT-S8-BDS', 'IT', 'BE', 'Sem VIII', 'ITDO801', 'Blockchain & Distributed Systems', TRUE),
    ('SUBJ-CM-S3-DST', 'COMPS', 'SE', 'Sem III', 'CSC302', 'Discrete Structures', TRUE),
    ('SUBJ-CM-S3-DSC', 'COMPS', 'SE', 'Sem III', 'CSC303', 'Data Structures', TRUE),
    ('SUBJ-CM-S4-AOA', 'COMPS', 'SE', 'Sem IV', 'CSC402', 'Analysis of Algorithms', TRUE),
    ('SUBJ-CM-S4-OPS', 'COMPS', 'SE', 'Sem IV', 'CSC404', 'Operating Systems', TRUE),
    ('SUBJ-CM-S5-CNT', 'COMPS', 'TE', 'Sem V', 'CSC502', 'Computer Networks', TRUE),
    ('SUBJ-CM-S5-SPC', 'COMPS', 'TE', 'Sem V', 'CSC504', 'System Programming & Compiler Construction', TRUE),
    ('SUBJ-CM-S6-MLN', 'COMPS', 'TE', 'Sem VI', 'CSC602', 'Machine Learning', TRUE),
    ('SUBJ-CM-S6-AIN', 'COMPS', 'TE', 'Sem VI', 'CSC604', 'Artificial Intelligence', TRUE),
    ('SUBJ-CM-S7-CSS', 'COMPS', 'BE', 'Sem VII', 'CSC702', 'Cryptography & System Security', TRUE),
    ('SUBJ-CM-S8-DSC', 'COMPS', 'BE', 'Sem VIII', 'CSC801', 'Distributed Computing', TRUE),
    ('SUBJ-AI-S3-DSC', 'AIDS', 'SE', 'Sem III', 'ADC302', 'Data Structures', TRUE),
    ('SUBJ-AI-S3-PDS', 'AIDS', 'SE', 'Sem III', 'ADC303', 'Probability & Statistics for Data Science', TRUE),
    ('SUBJ-AI-S4-OPS', 'AIDS', 'SE', 'Sem IV', 'ADC402', 'Operating Systems', TRUE),
    ('SUBJ-AI-S4-MLN', 'AIDS', 'SE', 'Sem IV', 'ADC404', 'Machine Learning', TRUE),
    ('SUBJ-AI-S5-DPL', 'AIDS', 'TE', 'Sem V', 'ADC502', 'Deep Learning', TRUE),
    ('SUBJ-AI-S5-NLP', 'AIDS', 'TE', 'Sem V', 'ADC503', 'Natural Language Processing', TRUE),
    ('SUBJ-AI-S6-BDA', 'AIDS', 'TE', 'Sem VI', 'ADC601', 'Big Data Analytics', TRUE),
    ('SUBJ-AI-S6-CVN', 'AIDS', 'TE', 'Sem VI', 'ADC603', 'Computer Vision', TRUE),
    ('SUBJ-AI-S7-MLO', 'AIDS', 'BE', 'Sem VII', 'ADC701', 'MLOps', TRUE),
    ('SUBJ-AI-S8-GAI', 'AIDS', 'BE', 'Sem VIII', 'ADC801', 'Generative AI & Ethics', TRUE),
    ('SUBJ-EX-S3-EDC', 'EXTC', 'SE', 'Sem III', 'ECC302', 'Electronic Devices & Circuits', TRUE),
    ('SUBJ-EX-S3-DSD', 'EXTC', 'SE', 'Sem III', 'ECC303', 'Digital System Design', TRUE),
    ('SUBJ-EX-S4-SNS', 'EXTC', 'SE', 'Sem IV', 'ECC402', 'Signals & Systems', TRUE),
    ('SUBJ-EX-S4-MCR', 'EXTC', 'SE', 'Sem IV', 'ECC404', 'Microcontrollers', TRUE),
    ('SUBJ-EX-S5-DCM', 'EXTC', 'TE', 'Sem V', 'ECC502', 'Digital Communication', TRUE),
    ('SUBJ-EX-S5-EMB', 'EXTC', 'TE', 'Sem V', 'ECC504', 'Embedded Systems', TRUE),
    ('SUBJ-EX-S6-VLS', 'EXTC', 'TE', 'Sem VI', 'ECC602', 'VLSI Design', TRUE),
    ('SUBJ-EX-S7-WNW', 'EXTC', 'BE', 'Sem VII', 'ECC701', 'Wireless Networks', TRUE),
    ('SUBJ-EX-S8-OPT', 'EXTC', 'BE', 'Sem VIII', 'ECC801', 'Optical Communication', TRUE)
ON CONFLICT (dept_code, semester, subject_name) DO NOTHING;

-- Refresh PostgREST schema cache immediately
NOTIFY pgrst, 'reload schema';
