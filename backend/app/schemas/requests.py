"""Pydantic request and response models for SecureStamp API."""

from typing import Any, Dict, List, Optional
from pydantic import BaseModel, ConfigDict, Field


class ChangePasswordRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    current_password: str = Field(..., min_length=1, max_length=256)
    new_password: str = Field(..., min_length=12, max_length=256)


class PaperFetchRequest(BaseModel):
    subject: str = "Computer Science"
    total_marks: int = 20
    difficulty: Optional[str] = None
    co: Optional[str] = None
    current_time: Optional[str] = None
    total_questions: Optional[int] = None
    difficulty_quota: Optional[Dict[str, int]] = None
    easy_pct: Optional[float] = None
    medium_pct: Optional[float] = None
    moderate_pct: Optional[float] = None
    hard_pct: Optional[float] = None
    blueprint: Optional[Dict[str, Any]] = None
    pattern_blueprint: Optional[Dict[str, Any]] = None
    pattern_id: Optional[str] = None


class EncryptedQuestionBlock(BaseModel):
    question_id: str
    marks: int
    difficulty: Optional[str] = "Medium"
    bloom_level: Optional[str] = "L2-Understand"
    co_mapping: Optional[str] = "CO1"
    topic: Optional[str] = "General"
    enc_key_blob: str      # Base64 encoded
    ciphertext_blob: str   # Base64 encoded


class PaperPayloadResponse(BaseModel):
    paper_id: str
    subject: str
    difficulty: Optional[str] = "All"
    co: Optional[str] = "All"
    total_marks: int
    valid_from: str
    valid_until: str
    entropy_seed: str
    server_signature: str
    blocks: List[EncryptedQuestionBlock]


class IngestTextRequest(BaseModel):
    content: str
    subject: Optional[str] = "Computer Science"
    pin: Optional[str] = None
    teacher_username: Optional[str] = None


class PreviewQuestionsRequest(BaseModel):
    content: str
    subject: Optional[str] = "Computer Science"
    custom_cos: Optional[List[str]] = None
    paper_mode: Optional[str] = "theory"
    teacher_username: Optional[str] = None


class SpellcheckRequest(BaseModel):
    text: str


class DedupScanRequest(BaseModel):
    questions: List[Dict[str, Any]]
    threshold: float = Field(85.0, ge=70.0, le=100.0)


class DedupRemoveRequest(BaseModel):
    questions: List[Dict[str, Any]]
    indices_to_remove: Optional[List[int]] = None
    threshold: float = Field(85.0, ge=70.0, le=100.0)


class ConfirmVaultRequest(BaseModel):
    questions: List[Dict[str, Any]]
    subject: str = "Computer Science"
    pin: Optional[str] = None
    verified: bool = False
    author_id: Optional[str] = "TR-101"
    author_name: Optional[str] = "Faculty"
    department: Optional[str] = ""
    class_year: Optional[str] = "BE"
    semester: Optional[str] = "Semester VII"


class BlueprintSaveRequest(BaseModel):
    subject: str
    blueprint: Dict[str, Any]


class BlueprintPresetSaveRequest(BaseModel):
    subject: str = "General"
    blueprint: Dict[str, Any]


class CreatePrintJobRequest(BaseModel):
    user_id: Optional[str] = "COE-CHIEF"
    exam_title: Optional[str] = None
    subject: Optional[str] = None
    copies: Optional[int] = 1
    operator_note: Optional[str] = ""
    assigned_operator: Optional[str] = None
    operator_id: Optional[str] = None
    station_id: Optional[str] = None
    print_job: Optional[Dict[str, Any]] = None
    difficulty_quota: Optional[Dict[str, int]] = None
    easy_pct: Optional[float] = None
    medium_pct: Optional[float] = None
    moderate_pct: Optional[float] = None
    hard_pct: Optional[float] = None
    blueprint: Optional[Dict[str, Any]] = None
    blueprint_json: Optional[Dict[str, Any]] = None
    pattern_blueprint: Optional[Dict[str, Any]] = None
    pattern_id: Optional[str] = None
    total_questions: Optional[int] = None
    topics: Optional[List[str]] = None
    expires_in_minutes: Optional[int] = None
    not_before: Optional[str] = None


class CreateOperatorRequest(BaseModel):
    username: str
    full_name: str = ""
    password: str
    station_id: Optional[str] = None
    mlkem_public_key_b64: Optional[str] = None


class StationEnrollRequest(BaseModel):
    station_id: str
    mlkem_public_key_b64: str
    station_auth_pubkey_b64: Optional[str] = None
    operator_username: Optional[str] = None
    sk: Optional[str] = None
    secret_key: Optional[str] = None
    encrypted_sk: Optional[str] = None
    private_key: Optional[str] = None


class StationApproveRequest(BaseModel):
    fingerprint_sha256: str
    password: str


class StationRejectRequest(BaseModel):
    reason: str
    password: str


class StationRevokeRequest(BaseModel):
    reason: Optional[str] = ""
    password: str


class StationChallengeRequest(BaseModel):
    station_id: str


class StationLocalSetupRequest(BaseModel):
    station_id: str
    operator_username: Optional[str] = None
    passphrase: str
    force: bool = False


class StationUnlockRequest(BaseModel):
    passphrase: str
    station_id: Optional[str] = None


class StationSignAssertionRequest(BaseModel):
    station_id: str
    nonce: str


class OperatorLoginRequest(BaseModel):
    username: str
    password: str


class OperatorPrintConfirmRequest(BaseModel):
    password: str
    printer_name: Optional[str] = None
    retry_batch_id: Optional[str] = None
    force_new_batch: bool = False
    enable_text_watermark: bool = False
    preview_only: bool = False
    readiness_attestation: Optional[Dict[str, Any]] = None
    print_settings: Optional[Dict[str, Any]] = None
    paper_size: Optional[str] = None
    color_mode: str = "mono"
    duplex_mode: str = "simplex"
    send_flush_page_after: bool = True
    async_stream: bool = False
    station_id: Optional[str] = None
    idempotency_key: Optional[str] = None


class OperatorPreflightRequest(BaseModel):
    password: str
    station_id: Optional[str] = None


class OperatorResumeRequest(BaseModel):
    password: str
    copies_already_printed: int = 0
    printer_name: Optional[str] = None
    print_settings: Optional[Dict[str, Any]] = None
    paper_size: Optional[str] = None
    color_mode: str = "mono"
    duplex_mode: str = "simplex"
    send_flush_page_after: bool = True
    async_stream: bool = False
    enable_text_watermark: bool = False
    station_id: Optional[str] = None


class OperatorReprintJammedRequest(BaseModel):
    password: str
    count: int = 1
    copies_intact: Optional[int] = None
    printer_name: Optional[str] = None
    print_settings: Optional[Dict[str, Any]] = None
    paper_size: Optional[str] = None
    color_mode: str = "mono"
    duplex_mode: str = "simplex"
    enable_text_watermark: bool = False
    station_id: Optional[str] = None


class PrinterFlushDramRequest(BaseModel):
    printer_name: Optional[str] = None


class OperatorSecurityViolationRequest(BaseModel):
    violation_type: str
    job_id: Optional[str] = ""
    detail: Optional[str] = ""
    station_id: Optional[str] = ""


class FingerprintGenerateRequest(BaseModel):
    job_id: str
    copies_requested: int = 1
    printer_id: str = ""
    operator_id: str = ""
    retry_batch_id: Optional[str] = None
    force_new_batch: bool = False


class ReactivateOperatorRequest(BaseModel):
    reason: str = ""


class AssignPrintJobRequest(BaseModel):
    assigned_operator: str
    station_id: Optional[str] = None


class ForensicPurgeChallengeRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    password: str
    verification_status: Optional[str] = ""


class ForensicPurgeConfirmRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    password: str
    confirmation_token: str
    verification_status: Optional[str] = None


class InstituteAuthLoginRequest(BaseModel):
    username: str
    password: str
    expected_role: Optional[str] = None


class EmergencyFreezeRequest(BaseModel):
    enabled: bool
    password: str
    reason: str = ""


class ProvisionUserRequest(BaseModel):
    username: str
    full_name: str = ""
    role: str
    department_code: str = ""
    password: str
    access_valid_from: Optional[str] = None
    access_valid_until: Optional[str] = None


class UpdateUserRequest(BaseModel):
    full_name: Optional[str] = None
    department_code: Optional[str] = None
    is_active: Optional[bool] = None
    access_valid_from: Optional[str] = None
    access_valid_until: Optional[str] = None


class ResetUserPasswordRequest(BaseModel):
    new_password: str


class DepartmentCreateRequest(BaseModel):
    dept_code: str
    dept_name: str
    is_active: bool = True


class SubjectAssignmentCreateRequest(BaseModel):
    username: str
    dept_code: str
    subject_name: str
    semester: str = ""


class CatalogSubjectCreateRequest(BaseModel):
    dept_code: str = Field(..., min_length=1, max_length=24)
    year_label: Optional[str] = Field(default=None, max_length=16)
    semester: str = Field(..., min_length=1, max_length=32)
    subject_code: Optional[str] = Field(default=None, max_length=32)
    subject_name: str = Field(..., min_length=2, max_length=160)


class BulkAssignmentItem(BaseModel):
    dept_code: str = Field(..., min_length=1, max_length=24)
    semester: str = Field(..., min_length=1, max_length=32)
    subject_name: str = Field(..., min_length=1, max_length=160)


class BulkScopeItem(BaseModel):
    dept_code: str = Field(..., min_length=1, max_length=24)
    semester: str = Field(..., min_length=1, max_length=32)


class BulkSubjectAssignmentsRequest(BaseModel):
    username: str = Field(..., min_length=2, max_length=64)
    assignments: List[BulkAssignmentItem] = Field(default_factory=list)
    replace_for_selected_scopes: bool = True
    selected_scopes: List[BulkScopeItem] = Field(default_factory=list)

