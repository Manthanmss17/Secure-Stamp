# SecureStamp Internal Pilot Results Sheet

- **Pilot Date:** `YYYY-MM-DD`
- **Operators / Proposers / Approvers (Distinct Humans):**
  - `pilot-ia`: ______________________
  - `pilot-coe`: _____________________
  - `pilot-approver-1`: ______________
  - `pilot-approver-2`: ______________
  - `pilot-teacher-1`: _______________
  - `pilot-operator-1`: ______________
- **Environment:** Single-PC / Two-PC (`v10` commit: `________`), Dummy Subject: `Pilot Cryptography`
- **Printer Tested:** ____________________________________

---

## Scenario Execution Results

| # | Scenario | Result (`PASS` / `FAIL` / `NOT RUN`) | Observed Timings / Metrics | Evidence Reference (File / Screenshot / Log Line) | Notes |
| :---: | :--- | :---: | :--- | :--- | :--- |
| 1 | Happy Path End-to-End (Dummy Papers -> Physical Print `DONE`) | `NOT RUN` | `T_total=__s` | `s01_done_job.png` | |
| 2 | Two-Person Approval & Role Separation | `NOT RUN` | — | `s02_two_person_denials.log` | |
| 3 | Wrong-Role, Unauthenticated & Forced Password Change (`403`) | `NOT RUN` | — | `s03_rbac_and_forced_pw.log` | |
| 4 | Emergency Freeze (In-Flight & Cached Job) | `NOT RUN` | — | `s04_freeze_blocked.png` | |
| 5 | Anti-Reprint (`409`), Station Clone, Expired & Tampered Rejection | `NOT RUN` | — | `s05_replay_tamper.log` | |
| 6 | Mid-Print Power Cut (`taskkill /F`) & Recovery | `NOT RUN` | — | `s06_powercut_recovery.log` | |
| 7 | Operator Lockout & `PILOT-IA` Reactivation | `NOT RUN` | — | `s07_lockout_reactivate.log` | |
| 8 | Audit Chain Verify (Before/After) & Backup/Restore Drill | `NOT RUN` | — | `s08_audit_backup_drill.txt` | |
| 9 | Post-Run Canary Residue Scan (`pilot_residue_scan.py`) | `NOT RUN` | `hits=__` | `s09_residue_scan.json` | Spool elevated check needed if ACL denied |
| 10 | Wireshark Network & Port Exposure Checklist | `NOT RUN` | — | `s10_wireshark_tls_only.png` | |
| 11 | Concurrent Operator Login Load Measurement | `NOT RUN` | `N=__ p95=__ms` | Baseline ref: 10 concurrent -> 3147.58 ms (2 vCPU) | |

---

## Cleanup & Hygiene Sign-Off

- [ ] `python scripts/pilot_cleanup.py` completed with typed confirmation (`containers=0`, `volumes=0`, `pilot_runtime` removed).
- [ ] `python scripts/list_accounts_report.py --fail-on-pilot` exited `0` (zero `PILOT-*` accounts remaining).
- [ ] `python scripts/pilot_residue_scan.py` reported zero unexpected canary hits outside vault.

---

## Overall Verdict Summary

- **Dummy Internal Pilot Verdict:** `[ ] PASS (Internal Pilot Complete)` / `[ ] FAIL` / `[X] INCOMPLETE`
- **Live University Exam Verdict:** **NO-GO** *(Pilot uses dummy papers only; live exam readiness remains gated on items in [`docs/PILOT_READINESS.md`](PILOT_READINESS.md)).*
- **Open Issues / Mismatches Observed:**
  1. ________________________________________________________________________
  2. ________________________________________________________________________
