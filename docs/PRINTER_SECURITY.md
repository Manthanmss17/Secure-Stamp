# SecureStamp Printer & Spooler Security Guide

## 1. Supported Printer Transports & Risk Posture

Per owner policy, **USB pendrives and Raspberry Pi edge nodes are retired**. The **printer** (USB cable or authenticated network link) is the sole physical hardware dependency at the Print Station.

`station_agent/printer_health.py` evaluates connectivity and transport posture before printing:

| Transport Type | Example Port / Queue | Risk Level | Policy in SecureStamp |
| :--- | :--- | :--- | :--- |
| **Direct USB Cable** | `USB001` / `USBPRINT` | Lowest network exposure | Allowed (`_probe_usb_printer_present`) |
| **IPPS (IPP over TLS)** | `https://<printer-ip>:631/ipp/print` | Low (encrypted in transit) | Preferred for network exam-cell printers on an isolated VLAN |
| **Raw TCP / JetDirect** | `socket://<printer-ip>:9100` | Medium (cleartext on wire) | Only on isolated Print-Room VLAN with static IP ACL |
| **Plain IPP / LPR / WSD** | `ipp://...:631`, LPR, WSD | Medium–High | Allowed only on isolated VLAN; disable unauthenticated discovery |
| **Shared Network Queue** | `\\server\printer` | High (intermediate print server disk spool) | Blocked by default / requires explicit COE risk approval |

Readiness flags emitted by `printer_health.py` (fail-closed):
- `USB_DISCONNECTED`
- `NETWORK_UNREACHABLE`
- `KEEP_PRINTED_JOBS_ENABLED`
- `WORK_OFFLINE`
- `SPOOLER_NOT_DIRECT` (Windows queue not set to `PRINT_DIRECTLY_TO_PRINTER`)

---

## 2. Mandatory Printer Hardware Hardening Checklist

High-volume exam-cell printers often run embedded Linux/RTOS with internal HDDs/SSDs/NVMe drives that retain page bitmaps unless explicitly hardened:

1. **Disable Walk-Up USB Print & Scan-to-USB:** Disable front-panel USB host ports in the device EWS/admin console so unauthorized users cannot insert pendrives or copy spooled jobs.
2. **Disable Job Retention, Mailbox & Sample-Print Storage:** Set *Job Storage*, *Secure Print Retention*, *Stored Jobs*, and *Reprint Hold* to **Off / Immediate Erase**.
3. **Enable Disk Encryption & Overwrite Erase:** Enable printer TPM/FIPS storage encryption (where supported) and multi-pass/cryptographic *Image Overwrite* after every job. Before retiring or servicing a printer, execute the vendor cryptographic erase / factory NVRAM wipe.
4. **Harden Management Interfaces:** Change default factory admin passwords immediately, disable HTTP admin in favor of HTTPS with valid certificates, and restrict EWS access to the COE/Admin management subnet.
5. **Disable Legacy Cleartext Protocols:** Turn **off** FTP, Telnet, TFTP, SMBv1, SNMPv1/v2c (use SNMPv3 authPriv only if monitoring is required), Bonjour/mDNS, and WSD outside dedicated segments.
6. **Firmware Hygiene:** Verify signed vendor firmware updates quarterly against CVE advisories for printer PostScript/PCL/IPP parsers.
7. **Network Isolation:** Place network exam-cell printers on a dedicated firewall-segmented VLAN that allows traffic **only** from authorized Print Station IP addresses on port `631` (IPPS) or `9100` (RAW).

---

## 3. Windows Spooler (`System32\spool\PRINTERS`) & SSD Residual Risk

- **Direct-to-Printer Streaming (`Direct = True`):** `printer_health.py` enforces disabling `"Keep printed documents"` (`KEEP_PRINTED_JOBS_ENABLED`) and requires direct printing so Windows minimizes `.SHD` / `.SPL` spool retention.
- **BitLocker Full-Disk Encryption:** Every Windows Print Station **must** enable BitLocker with TPM PIN so any transient Windows spooler file or swap page (`pagefile.sys`) is encrypted at rest.
- **Targeted Spool Purge Only:** `purge_printer_spooler(printer_name)` is never called at module import time; it runs **only** on explicit operator action and targets only the selected printer queue.
- **Residual Risk (GDI Spooler & Sumatra Fallback):** Windows GDI print drivers and fallback rendering (`SUMATRA_PATH`) can still touch OS print subsystems or NAND wear-leveling blocks where multi-pass user-space overwrite is best-effort on SSDs. Treat BitLocker + printer disk encryption + locked physical exam cell as mandatory defense-in-depth.
