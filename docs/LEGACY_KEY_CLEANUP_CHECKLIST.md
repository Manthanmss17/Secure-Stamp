# Legacy Key & USB Media Destruction Checklist (P3.e)

1. Verify `scripts/rotate_and_migrate_d1b.py` succeeded, re-encrypted counts match `vault.db`, and one full print rehearsal passed with per-station ML-KEM-768 keys.
2. Run the read-only inventory scanner on admin workstations, backups, and removable drives before cleanup:
   ```powershell
   python scripts/inventory_legacy_keys.py D:\ E:\ F:\ C:\Users\coe_admin\Desktop
   ```
   The scanner outputs only path, byte size, UTC modified time, and SHA-256 digest (never key contents).
3. Record each discovered SHA-256 digest in the destruction log (date, custodian, witness).
4. **SSD & USB Flash Wear-Leveling Caveat:** Single-file overwrite utilities (`cipher /w`, `shred`, `sdelete`) do **not** reliably erase wear-leveled NAND flash blocks, TRIMed pages, or remap spares on USB pendrives and SSDs.
   - **USB pendrives:** Physically destroy (shred/crush NAND) OR full-volume hardware/BitLocker encryption followed by full reformat + physical retirement from exam circulation.
   - **Host SSDs:** Enable full-disk BitLocker before removing `keys/` copies, trigger OS `cipher /w` on free space only as supplementary hygiene, and rotate any key that ever resided on an unencrypted drive.
5. Re-run `python scripts/inventory_legacy_keys.py <paths...>` and confirm exit code `0`.
