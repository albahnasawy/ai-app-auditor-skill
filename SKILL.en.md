---
name: ai-app-auditor
description: >-
  VeriVibe Pro (OWASP & Sensitive Systems Auditor): Comprehensive OWASP (Web & API Top 10) security and operational auditing tool and skill specialized for high-stakes projects (payments, financial/government PII, complex RBAC/multi-tenancy, RLS, automated tests, and 390px RTL/LTR i18n mobile UX) in Arabic, English, or any language before production launch.
---

# VeriVibe Pro — OWASP & Sensitive Systems Pre-Launch Auditor

## Scope & Honesty

This skill combines an **automated static pre-auditor tool** ([scripts/static_audit.py](./scripts/static_audit.py)) with a strict **OWASP Web & API Top 10** engineering and security auditing methodology, including a dedicated playbook for sensitive/high-stakes applications.

- **Strong First Line of Defense:** Designed to expose mock/fake functionality, client-only storage illusions, and critical OWASP and business-logic vulnerabilities backed by concrete evidence before deployment.
- **High-Stakes Production Systems (Payments, Financial/Government PII, Complex Permissions):** This audit does **not** replace full automated test suites (Unit / Integration / E2E) or independent external penetration testing and regulatory compliance audits (e.g., PCI-DSS, ISO). Instead, it surfaces gaps in those controls and documents them explicitly.

---

## Pre-Flight

1. **Define Scope:** State in two lines what the user asked for, what is in scope, and what is out of scope before starting.
2. **Confirm Target:** Ask for the local repository path, live application URL, or GitHub URL if unclear.
   - For private GitHub repositories: inspect any local clone first if available, or require explicit written user permission and read tokens from environment variables only (never print tokens in any file or report).
3. **Classify Sensitivity Tier:**
   - `Standard`: Informational site or general app without payments, sensitive PII, or multi-level permissions.
   - `High-Stakes (Sensitive)`: Any project handling **payments/financial flows**, **financial, government, or sensitive PII data**, or **complex RBAC/ABAC & multi-tenancy**.
4. **No Assumptions:** Never assume a backend, database, real persistence, or server-side authorization exists just because the UI looks complete. Never mix findings or decisions from a different project.

---

## Step 1: Run the Static Pre-Auditor Tool (Mandatory for Local Codebases)

When a local codebase is available, run the bundled zero-dependency Python pre-auditor first (where `<SKILL_DIR>` is the installed `ai-app-auditor` skill folder containing `./scripts/static_audit.py`):

```bash
python "<SKILL_DIR>/scripts/static_audit.py" "<PROJECT_PATH>" --lang en
```

- Pass `--lang ar` for Arabic output, `--lang en` for English output, or `--json` for structured JSON output.
- The script automatically scans for: committed `.env` files, hardcoded secrets/keys (automatically masked), XSS/SQL/Command injection sinks, disabled TLS verification, permissive CORS/DEBUG flags, client-side token/role storage, missing Supabase RLS or permissive `(true)` policies, webhook/payment tampering heuristics, and automated test/lockfile/CI inventory.
- **Do not stop at static output:** Use it as a starting map, then conduct line-by-line code review and live verification.

---

## Step 2: The Seven Audit Axes

### 1. Real Operation & Live Persistence
- Operate the app as a real user from initial login/entry through completing a full end-to-end business workflow (not a single click).
- Enter clearly marked test data (`test` / `verivibe-test`), reload the page, close and reopen the browser, and verify whether the data actually persisted.
- Inspect the true storage layer (database / Supabase / Firestore vs browser `localStorage`/`sessionStorage`) and flag browser-only storage explicitly.
- Test edge cases: empty inputs, negative/invalid values, and weak/offline network conditions.

### 2. Comprehensive Security — OWASP Web & API Top 10
Review and verify against [references/owasp-checklist.md](./references/owasp-checklist.md) across both source code and live endpoints:
- **A01 Broken Access Control & API1/API5:** Server-side authorization on every endpoint, IDOR/BOLA, horizontal & vertical privilege escalation, CORS, CSRF, Path Traversal.
- **A02 Cryptographic Failures:** Enforced HTTPS/TLS, proper password hashing (`Argon2`/`bcrypt`), zero leaked secrets in code or frontend bundles.
- **A03 Injection:** SQLi, NoSQLi, XSS, Command Injection, Open Redirect.
- **A04/A05 Design & Misconfiguration:** Rate limiting, trust boundaries, Security Headers (`CSP`, `HSTS`, `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`), debug disabled.
- **A07 Auth & Session/JWT:** Secure cookie flags (`HttpOnly`, `Secure`, `SameSite`), JWT signature/algorithm/expiry validation, brute-force protection.
- **A09/A10 Logging & SSRF:** Audit logs free of secrets/PII, SSRF URL allowlisting/private-IP blocking.
- **Database & BaaS Rules:** Supabase RLS enabled without open `USING (true)` on private tables; Firestore rules enforcing ownership and field schemas.
- **Safe Live Probing (`curl`):** Read public frontend bundles or API docs first to construct valid payloads; run non-destructive probes only; cap brute-force checks at **3 failed attempts**. Note that an empty login page returning `200 OK` without protected data is not a vulnerability.
- **SPA / Next.js Note:** Do not rely on initial prerendered HTML alone to conclude that persistence is missing or that `/admin` lacks a password input; inspect `CSP connect-src` headers and published JavaScript bundles before reporting a high-severity finding.

### 3. Sensitive Systems Deep Audit (Mandatory for `High-Stakes` Tier)
Whenever payments, financial/government PII, or complex permissions are present, execute [references/sensitive-systems-checklist.md](./references/sensitive-systems-checklist.md):
- **Payments & FinTech:** Server-only price/tax/discount calculation, cryptographic webhook signature verification on raw body + replay protection, idempotency keys and DB transactions/locks against race conditions, immutable financial ledger, and PCI-DSS hygiene (no raw PAN/CVV storage or logging).
- **Financial, Government & Sensitive PII:** Data minimization via strict DTOs, encryption in transit and at rest (field-level for high-sensitivity IDs/accounts), read/export audit logs, private storage with short-lived signed URLs, and CSV formula injection protection.
- **Complex RBAC/ABAC & Multi-Tenancy:** Deny-by-default middleware, deriving `tenant_id`/`org_id` strictly from verified session/token, cross-tenant & role escalation tests, Maker-Checker anti-self-approval, and server-enforced state machines.

### 4. Mobile, Localization & Direction (`RTL / LTR & i18n — 390px`)
- Measure real viewport rendering at `390px` width in a real browser / Playwright and verify zero horizontal overflow (`scrollWidth <= clientWidth`).
- Measure interactive touch targets and flag any control smaller than `36px` (recommended `44px`).
- Verify direction and locale attributes: `dir="rtl"` for RTL languages (Arabic, Hebrew, Persian, Urdu) and `dir="ltr"` for LTR languages (English, French, etc.), accurate `<html lang="...">`, and visual contrast.
- For multi-language (`i18n`) apps: test switching languages, confirm direction flips automatically, and check for raw translation keys (e.g., `hero.title`), clipped/overlapping text, or broken date/number/currency formatting.

### 5. Identity, UX & Error Handling
- Consistent branding, colors, typography, app name, and logo across all pages including auth screens.
- Clear user-facing error messages on failure without silent failures and without leaking stack traces or internal DB details.

### 6. Automated Testing, Supply Chain & Maintainability
- Verify presence and execution of Unit, Integration, and E2E tests (`npm test`, `pytest`, `playwright`) and report exact pass/fail counts (or flag missing critical test coverage as an open finding in sensitive projects).
- Check dependency security (`npm audit` / `pip-audit`, lockfiles) and verify backup & rollback readiness.

### 7. Mandatory Re-Verification After Every Fix
- **Never close a finding** until re-running the exact test that exposed it and recording the new timestamp and concrete evidence.
- Recalculate the readiness score after each fix batch; never copy an old score.

---

## Strict Rules

1. **Zero Fabrication:** Every finding must come from a live check or actual code inspection. If a check was not executed, mark it explicitly as `Not Executed` with the reason.
2. **Label Evidence Type:** Clearly tag each result as `Live Verified`, `Code Evidence`, or `Manual Verification Required` (e.g., hosting dashboard secret rotation, external pentest).
3. **Never Leak Secrets:** If a secret or credential is found, report only its file path and line number — never print its value.
4. **Clear Language:** Deliver the final report in the same language as the user's request (Arabic, English, or any language requested by the user), explaining technical findings plainly and accurately.

---

## Final Report Format & Ready-to-Use Fix Prompt

### Report Structure
1. **Executive Summary:** Sensitivity Tier (`Standard` / `High-Stakes`), Readiness Score (`(Passed Checks / Total Executed Checks) × 100` — do not deflate the score with unverified manual checklist items), open & closed finding counts, and automated test posture.
2. **Findings Ordered by Severity:** `Critical` -> `High` -> `Medium` -> `Low`.
3. **Prioritized Remediation Plan:** Ordered fix steps plus items requiring manual/external assurance.

### Per-Finding Format + Fix Prompt Template

For every open finding, include:
- **Issue:** One clear sentence describing the real impact.
- **Category:** (e.g., `OWASP A01: Broken Access Control` or `Payment Integrity`).
- **Severity:** `Critical` | `High` | `Medium` | `Low` + brief rationale.
- **Evidence & Type:** (`Live Verified` / `Code Evidence`) + `file:line` or HTTP method/status/timestamp.
- **Numbered Fix Steps** + **Ready-to-Use Fix Prompt**:

```text
Application: [App name or path]
Issue: [Clear one-sentence description]
Category & Severity: [OWASP / Sensitive Category — Severity]
Evidence: [File path & line number, or test method, HTTP status, and timestamp]

Execute in order:
1. [Exact step 1]
2. [Exact step 2]
3. [Add or update an automated test covering this case]

Verify after fix:
Re-run the exact same check/test and paste the observed output (HTTP status/test result and timestamp). Do not reply with just "done".

Mandatory rules:
- Do not break working features.
- Never place secrets or keys in source code or API responses.
- Ask immediately if a design decision is ambiguous instead of guessing.
```
