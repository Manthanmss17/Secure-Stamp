> **[ARCHIVED DOCUMENT]** Historical Phase-0 planning artifact retained for reference only. See [docs/ARCHITECTURE.md](../ARCHITECTURE.md) and [README.md](../../README.md) for current behavior (USB pendrives, Raspberry Pi lsblk, and RSA-2048 have been retired).

# JOB_PROVISION_PLAN.md
## Phase 0: Discovery & Implementation Plan for Print Job Provisioning

### 1. Existing System Analysis
- **File Writing Today**:
  - `provision_key.py::provision_drive(drive_path, user_id)`:
    - Copies `keys/secret_key.json` -> `<drive_path>/secret_key.json`
    - Creates `<drive_path>/key_metadata.json`
    - Performs read-back SHA-256 verification of both files against memory baselines
    - Appends hash-chained audit record via `audit_log.append_audit_event("KEY_PROVISIONED", ...)`
    - Optionally inserts audit row to Supabase `events` table
  - `server.py::provision_physical_drive()`:
    - Route: `POST /admin/provision/provision` (requires `X-Admin-Password`, localhost only `127.0.0.1`)
    - Validates request and delegates to `provision_key.provision_drive()`
- **Paper Configuration State in `EdgeNodeTab`** (`frontend/src/App.jsx`):
  - State holds:
    - `instituteName` (string)
    - `departmentName` (string)
    - `autonomousStatus` (string)
    - `examTitle` (string)
    - `branchName` (string)
    - `semesterName` (string)
    - `durationStr` (string)
    - `customInstructions` / `includeInstructions` (string / bool)
    - `paperViewMode` (`'autonomous'` / `'thermal'`)
  - `PhysicalKeyProvisioningCard` is invoked inside `EdgeNodeTab` and handles drive scanning, selection, and provisioning triggers.

---

### 2. Design Decisions
- **`provision_drive()` Signature**:
  - Surgical extension:
    ```python
    def provision_drive(
        drive_path: str,
        user_id: str = "COE-CHIEF",
        print_job: Optional[Dict[str, Any]] = None
    ) -> Dict[str, Any]
    ```
  - If `print_job` is provided:
    1. Reads `JOB_SIGNING_KEY` from environment. If missing or empty, **fails loudly** with `ValueError` ("FATAL: JOB_SIGNING_KEY is not set. Refusing to write unsigned print job.").
    2. Constructs and cryptographically signs `print_job.json` via pure helper `job_spec.py`.
    3. Writes `secret_key.json`, `key_metadata.json`, and `print_job.json` to the target drive.
    4. Performs read-back verification on **all three files**:
       - SHA-256 match for `secret_key.json`
       - SHA-256 match for `key_metadata.json`
       - SHA-256 match for `print_job.json`
       - Cryptographic HMAC-SHA256 signature verification on the read-back `print_job.json`
    5. Appends event to `local_audit_log.jsonl` with `job_id` and counts-only sections summary.
- **Audit Log Fields**:
  - `KEY_PROVISIONED` event payload receives:
    - `job_id`: `"JOB-<timestamp>"`
    - `job_summary`:
      - `layout`: layout string
      - `copies`: int
      - `total_sections`: int
      - `total_questions`: int
      - `counts`: `{"easy": int, "medium": int, "hard": int}`
  - *Topic Privacy Choice*: Specific topic strings are excluded from the audit log details (counts only are recorded) to keep the audit trail clean and focused on operational metrics without leaking syllabus metadata into access logs.
- **Topic Querying**:
  - Backend endpoint `GET /admin/provision/topics`:
    - Queries Supabase table `"questions"` for distinct `topic` values using server-side keys.
    - Falls back to `vault.db` SQLite if Supabase is offline/empty.
    - Returns array of unique topic strings to the frontend.

---

### 3. Shared Cryptographic Contract (`job_spec.py`)
```json
{
  "job_id": "JOB-<UTC timestamp compact>",
  "layout": "autonomous",
  "exam_title": "...",
  "institute": "...",
  "duration": "...",
  "instructions": "...",
  "semester_name": "...",
  "branch_name": "...",
  "sections": [
    {"topic": "<exact topic string>", "easy": 2, "medium": 3, "hard": 1}
  ],
  "copies": 1,
  "created_at": "<ISO 8601 UTC>",
  "provisioned_by": "COE-CHIEF",
  "hmac": "<hex HMAC-SHA256>"
}
```
HMAC Canonicalization:
`canonical = json.dumps(job_without_hmac_field, sort_keys=True, separators=(",",":")).encode("utf-8")`
`signature = hmac.new(JOB_SIGNING_KEY.encode(), canonical, hashlib.sha256).hexdigest()`

---

### 4. Files to Modify / Create
1. `job_spec.py` [NEW]: Pure helper functions for job validation, canonical JSON serialization, HMAC computation, and verification.
2. `provision_key.py` [MODIFY]: Accept `print_job`, enforce `JOB_SIGNING_KEY`, write and verify all three files, record `job_id` in audit log.
3. `server.py` [MODIFY]: Update `ProvisionRequest` model to accept `print_job`, update `/admin/provision/provision`, add `GET /admin/provision/topics`.
4. `frontend/src/lib/api.js` [MODIFY]: Add `getProvisionTopics` and update `provisionPhysicalKey`.
5. `frontend/src/App.jsx` [MODIFY]: Add "Configure Print Job" section to `PhysicalKeyProvisioningCard` (layout, header fields, copies, section builder with topic selector, live summary).
6. `test_job_tamper.py` [NEW]: Tamper test script checking valid vs modified print jobs.
7. `.env` [MODIFY]: Ensure `JOB_SIGNING_KEY` is configured.
