# CET231 – P14: SQL Injection: Exploit to Secure Code

**Team:** ZeroDay Guardians (Lab B4) | **Course:** CET231 Cyber & Information Security, Fall 2026
**University:** Elsewedy University of Technology (SU TECH), Cybersecurity Engineering

| # | Member | ID |
|---|--------|----|
| 1 | Mariem Hany (Team Leader) | 250101171 |
| 2 | Jana Hazem Attiya | 250102949 |
| 3 | Linda Ahmed Mohamed Ahmed Ouda | 250101920 |
| 4 | Nour Ibrahim | 240102848 |
| 5 | Alshimaa Abdelhamid | 240102631 |
| 6 | Retaj Ahmed | 240102969 |

---

## 1. What this package is

Artefact and evidence package for the Phase 2 report. The target is a **synthetic, isolated employee portal** ("ZeroDay Systems") with two pages:

- `login.php` – employee sign-in
- `search.php` – staff directory search

Stage 1 showed the baseline portal is vulnerable to SQL injection (OWASP Top 10:2021 A03, CWE-89). Stage 2 hardens it with four layers:

| Task | Control | Where to look |
|------|---------|---------------|
| T7 | Prepared statements (`mysqli`, bound parameters) | `Secure/app/login.php`, `Secure/app/search.php` |
| T8 | Server-side allow-list and length validation | same files; `Code_Changes.diff` |
| T9 | Least-privilege DB account (`portal_user`, `SELECT` on `sqli_lab.users` only); secrets from environment variables | `Secure/db/init.sql.template`, `Secure/app/db_conn.php`, `Secure/setup.py` |
| T10 | Nginx + ModSecurity v3 with OWASP CRS (blocking and DetectionOnly modes) | `docker-compose.yml` (`waf` service), `Before_After/`, `Kali_Retest/` |

T11 is the Kali Linux retest (`Kali_Retest/`). T12–T13 are the comparison and final report.

## 2. Ethics and scope

- Everything runs **only** in a local Docker lab bound to `127.0.0.1:8889`. The DB network is `internal: true`.
- All data is **synthetic** (`@zeroday-lab.local` addresses, made-up passwords). No real personal data.
- No campus network, internet or third-party system was tested.
- No live malware. `sqlmap` was used only against the lab target above.
- Do **not** point any tool at anything except the lab started from this package.

## 3. Folder layout

```
Project-Cyber/
├── README.md                     this file
├── docker-compose.yml            root Compose file (use this one)
├── Secure/                       Stage 2 source
│   ├── app/                      login.php, search.php, db_conn.php
│   ├── db/init.sql.template      schema + seed data (placeholder password)
│   ├── Dockerfile                php:8.4-apache + mysqli
│   └── setup.py                  generates .env and db/init.sql (local secrets)
├── Code_Changes.diff             Stage 1 → Stage 2 diff (baseline lines masked)
├── before/                       Stage 1 baseline: TC-01..05 screenshots, sqlmap_log.txt, hashes.txt
├── Screenshots/                  Stage 2 "AFTER" screenshots
├── HTTP_Requests/, HTTP_Responses/   archived request/response traces
├── Before_After/                 WAF blocking log, comparison workbook, hash CSVs
├── Kali_Retest/                  Logs/ (WAF + web logs, sqlmap detection-only) and Screenshots/
├── Documentation/                Test_Cases, Evidence_Log, Contribution_Log, AI_Disclosure_Log (.xlsx)
├── SHA256.txt                    SHA-256 manifest of this package
└── ZeroDay_SQLi_Lab_Stage1_Walkthrough.docx
```

> The redacted/cropped display copies of the Windows screenshots are in `P14_Windows_Display_Evidence/` (with `Display_Crop_Register.csv`). Cropping only, no retouching.

## 4. Environment

| Component | Version / image |
|-----------|-----------------|
| Host | Windows with Docker Desktop (Compose v2); Kali Linux for the retest |
| Web | `php:8.4-apache` + `mysqli` |
| Database | `mysql:8.4` |
| WAF | `owasp/modsecurity-crs:nginx` (ModSecurity 3.0.17, OWASP CRS 4.31.0 per archived logs) |
| Scanner | sqlmap 1.10.12 (Kali) |
| Setup script | Python 3 (standard library only) |

## 5. Install and run

Run everything from the **package root** (`Project-Cyber/`), in a fresh extraction.

```bash
# 1. Generate local secrets (once). Creates Secure/.env and Secure/db/init.sql
python Secure/setup.py

# 2. Build and start (db -> web -> waf)
docker compose --env-file Secure/.env up --build

# 3. Open
#    http://localhost:8889/login.php
#    http://localhost:8889/search.php

# 4. Stop and remove containers + DB volume
docker compose --env-file Secure/.env down -v
```

Notes:

- `setup.py` refuses to overwrite an existing `.env` or `init.sql`. Use a fresh extraction to regenerate.
- If port 8889 is busy, change the left side of `127.0.0.1:8889:8080` in `docker-compose.yml`.
- The generated `Secure/.env` and `Secure/db/init.sql` contain secrets. **They are not part of the submission** and are listed in `Secure/.gitignore`.
- **WAF mode:** the Compose file sets `MODSEC_RULE_ENGINE: "On"` (blocking). For the DetectionOnly runs, set it to `"DetectionOnly"` and restart the `waf` service.

## 6. Quick verification

```bash
docker compose --env-file Secure/.env ps          # db (healthy), web, waf running
curl -i http://localhost:8889/login.php           # expect HTTP 200
curl -i "http://localhost:8889/search.php?search=alice"
docker compose --env-file Secure/.env logs waf    # WAF audit entries
```

Syntax check of the PHP files (inside the web container):

```bash
docker compose --env-file Secure/.env exec web php -l /var/www/html/login.php
docker compose --env-file Secure/.env exec web php -l /var/www/html/search.php
docker compose --env-file Secure/.env exec web php -l /var/www/html/db_conn.php
```

Check DB privileges (least privilege):

```bash
docker compose --env-file Secure/.env exec db mysql -uroot -p -e "SHOW GRANTS FOR 'portal_user'@'%';"
```

## 7. Verify evidence integrity (SHA-256)

`SHA256.txt` lists every file in this package except itself. From the package root:

```bash
sha256sum -c SHA256.txt            # Linux / Kali / WSL
```

```powershell
# Windows PowerShell: single file
Get-FileHash -Algorithm SHA256 .\Before_After\AFTER_WAF_Blocking_Log.txt
```

- `SHA256_ORIGINAL.txt` is the earlier manifest, kept unchanged for history. It does not match the current layout exactly (see `Submission_Hash_Review.txt`).
- `before/hashes.txt`, `Before_After/*_SHA256.*` hold hashes for the baseline and Stage 2 evidence.
- A matching hash proves the file is unchanged. It does not prove the claim the file supports.

## 8. Key evidence

| Claim | Evidence |
|-------|----------|
| Baseline SQLi (boolean-blind, time-based blind on `search`) | `before/sqlmap_log.txt`, `before/TC-0x_*.png` |
| Prepared statements, validation, least privilege in place | `Secure/app/*`, `Code_Changes.diff`, `Screenshots/AFTER_Prepared_Statements.png`, `AFTER_Input_Validation.png`, `AFTER_Least_Privilege.png` |
| Normal login/search still work | `Screenshots/AFTER_Normal_*`, `AFTER_WAF_Normal_*`, `HTTP_Responses/` |
| WAF blocking mode returns 403 | `Before_After/AFTER_WAF_Blocking_Log.txt`, `Kali_Retest/Logs/KALI_WAF_Logs.txt` |
| DetectionOnly mode logs but does not block | `Kali_Retest/Logs/KALI_DetectionOnly_*` |
| Test and evidence registers | `Documentation/Test_Cases.xlsx`, `Evidence_Log.xlsx`, `Before_After/Before_After_Comparison.xlsx` |

## 9. Known limitations (stated honestly)

- Matched baseline-to-after results for TC-01 to TC-05 are **Pending**. No SQLi success rate is claimed.
- The full raw automated sqlmap output for the hardened target is empty (0 bytes), so exhaustive resistance is **not** claimed.
- Some archived WAF 403 entries reflect method restriction, not SQLi-specific blocking. The report separates these.
- The synthetic schema stores and compares passwords in plaintext. A real system needs salted password hashing (e.g. `password_hash()` / Argon2id).
- Logout evidence shows a return to the login page, not verified session termination.
- Contribution hours are team estimates, not a verified timesheet.

## 10. Disclosure and citations

- AI-assisted code and debugging are disclosed in `Documentation/AI_Disclosure_Log_Updated-v3.xlsx`. Every member must be able to explain every line of the submitted code.
- Third-party tools and components: sqlmap, OWASP ModSecurity CRS, ModSecurity, Nginx, MySQL, PHP/Apache Docker images. Full references are in the report.
- Individual contributions: `Documentation/Contribution_Log_Updated-v3.xlsx` and the ledger in the report (Section 12).

## 11. Submission checklist

- [ ] Final report PDF (12–15 pages + appendices)
- [ ] This ZIP (README, source/configs, evidence)
- [ ] Contribution ledger (Excel/PDF)
- [ ] Peer evaluation forms (confidential, separate)
- [ ] Demo slides (PDF/PPTX, 10 min)
- [ ] Raw evidence (logs, scans, hashes, screenshots)
- [ ] `Secure/.env` and `Secure/db/init.sql` **removed** from the ZIP
