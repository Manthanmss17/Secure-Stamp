/**
 * Username validation, role capability guidance, and non-secret pilot username
 * presets for Institute Admin provisioning (P2.3). Zero passwords stored here.
 */

const SAFE_USERNAME_RE = /^[a-z0-9._-]{2,80}$/;

export const ROLE_CAPABILITY_GUIDE = {
  COE: {
    label: 'COE (Controller of Examinations)',
    can: 'Propose or approve Print Stations (2-person rule), save subject blueprints, issue signed print jobs, inspect fleet queue & forensic traces.',
    cannot: 'Cannot approve a station they proposed themselves; cannot bypass Print Operator desktop execution; cannot vault papers without verified Teacher confirmation.',
  },
  TEACHER: {
    label: 'TEACHER (Faculty Paper Setter)',
    can: 'Upload/preview papers for assigned subjects only, resolve duplicate questions, confirm blind ML-KEM-768 vaulting.',
    cannot: 'Cannot upload to unassigned subjects, cannot enroll/approve stations, cannot create print jobs or access Print Operator printing.',
  },
  PRINT_OPERATOR: {
    label: 'PRINT_OPERATOR (Secure Print Station)',
    can: 'Sign in on Desktop Station Client, generate station keys, pass workstation readiness, print assigned jobs directly in RAM, recover interrupted prints.',
    cannot: 'Cannot enroll or approve stations, cannot access web portal builds, cannot read unqueued vault questions or admin audit controls.',
  },
};

export const PILOT_USERNAME_PRESETS = [
  { username: 'pilot-coe', full_name: 'Pilot COE Lead', role: 'COE', department_code: 'EXAM_CELL' },
  { username: 'pilot-approver-1', full_name: 'Pilot Approver One', role: 'COE', department_code: 'EXAM_CELL' },
  { username: 'pilot-approver-2', full_name: 'Pilot Approver Two', role: 'COE', department_code: 'EXAM_CELL' },
  { username: 'pilot-teacher-1', full_name: 'Pilot Teacher One', role: 'TEACHER', department_code: 'PILOT' },
  { username: 'pilot-operator-1', full_name: 'Pilot Print Operator One', role: 'PRINT_OPERATOR', department_code: 'PRINT_ROOM' },
];

export function validateAccountUsername(rawUsername, existingUsernames = []) {
  const uname = String(rawUsername || '').trim().toLowerCase();
  const existingSet = new Set((existingUsernames || []).map((u) => String(u || '').trim().toLowerCase()));
  const formatOk = SAFE_USERNAME_RE.test(uname) && uname !== '.' && uname !== '..';
  const isDuplicate = Boolean(uname) && existingSet.has(uname);
  const isPilot = /pilot/i.test(uname);

  let reason = '';
  if (!uname) {
    reason = 'Enter a lowercase username.';
  } else if (!formatOk) {
    reason = 'Use 2–80 lowercase letters, numbers, ".", "_", or "-" with no spaces.';
  } else if (isDuplicate) {
    reason = `Username '@${uname}' already exists.`;
  }

  return {
    normalized: uname,
    valid: Boolean(uname) && formatOk && !isDuplicate,
    formatOk,
    isDuplicate,
    isPilot,
    reason,
  };
}
