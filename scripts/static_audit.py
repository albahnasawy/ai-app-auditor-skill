#!/usr/bin/env python3
"""
VeriVibe Pro — Static Security & Readiness Pre-Auditor (OWASP & Sensitive Systems).
Read-only, zero-dependency Python 3 scanner. Never prints raw secret values.
Supports --lang ar (default) and --lang en.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterable

if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
if hasattr(sys.stderr, "reconfigure"):
    sys.stderr.reconfigure(encoding="utf-8", errors="replace")

SKIP_DIRS = {
    "node_modules",
    ".git",
    ".next",
    ".nuxt",
    ".svelte-kit",
    "dist",
    "build",
    "out",
    ".venv",
    "venv",
    "env",
    "__pycache__",
    "coverage",
    ".turbo",
    ".cache",
    "vendor",
    "target",
}

CODE_EXTS = {
    ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs",
    ".py", ".php", ".rb", ".go", ".java", ".cs",
    ".vue", ".svelte", ".astro",
}

ALL_TEXT_EXTS = CODE_EXTS | {
    ".sql", ".prisma", ".rules", ".json", ".yaml", ".yml", ".toml", ".env",
}

MAX_FILE_BYTES = 1_500_000
SELF_PATH = Path(__file__).resolve()

SEVERITY_KEYS = ("critical", "high", "medium", "low", "manual")
SEVERITY_LABELS = {
    "ar": {
        "critical": "حرجة",
        "high": "عالية",
        "medium": "متوسطة",
        "low": "منخفضة",
        "manual": "مراجعة يدوية",
    },
    "en": {
        "critical": "Critical",
        "high": "High",
        "medium": "Medium",
        "low": "Low",
        "manual": "Manual Review",
    },
}


@dataclass
class Finding:
    severity_key: str
    severity: str
    owasp: str
    rule: str
    file: str
    line: int
    message: str
    snippet: str = ""


@dataclass
class RuleDef:
    rule_id: str
    severity_key: str
    owasp: str
    pattern: re.Pattern[str]
    message_ar: str
    message_en: str
    mask_secret: bool = False
    exts: set[str] | None = None


RULES: list[RuleDef] = [
    RuleDef(
        "SEC-AWS-KEY",
        "critical",
        "OWASP A02: Cryptographic Failures",
        re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
        "مفتاح AWS Access Key ظاهر في الكود.",
        "AWS Access Key exposed in source code.",
        mask_secret=True,
    ),
    RuleDef(
        "SEC-STRIPE-LIVE",
        "critical",
        "OWASP A02 / Payment Security",
        re.compile(r"\b(?:sk|rk)_live_[0-9a-zA-Z]{16,}\b"),
        "مفتاح Stripe Live سري مكشوف في الكود.",
        "Stripe live secret key exposed in source code.",
        mask_secret=True,
    ),
    RuleDef(
        "SEC-PRIVATE-KEY",
        "critical",
        "OWASP A02: Cryptographic Failures",
        re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----"),
        "مفتاح خاص (Private Key) مضمّن داخل الملف.",
        "Embedded private key header found in file.",
        mask_secret=True,
    ),
    RuleDef(
        "SEC-HARDCODED-SECRET",
        "high",
        "OWASP A02: Cryptographic Failures",
        re.compile(
            r"""(?i)\b(?:jwt_secret|secret_key|service_role_key|supabase_service_role|api_secret|webhook_secret|db_password)\b\s*[:=]\s*["'][^"'\s]{8,}["']"""
        ),
        "اشتباه في وجود سر أو كلمة مرور مكتوبة مباشرة (Hardcoded) في الكود.",
        "Potential hardcoded secret or credential detected in source code.",
        mask_secret=True,
        exts=CODE_EXTS | {".json", ".yaml", ".yml", ".toml"},
    ),
    RuleDef(
        "SEC-PUBLIC-SECRET-ENV",
        "critical",
        "OWASP A02 / A05",
        re.compile(r"\b(?:NEXT_PUBLIC_|VITE_|REACT_APP_|PUBLIC_)[A-Z0-9_]*(?:SECRET|SERVICE_ROLE|PRIVATE_KEY|JWT_SECRET|DB_PASS)\b"),
        "متغير بيئة مخصص للواجهة الأمامية يحمل اسماً لسر أو مفتاح سيرفر حساس.",
        "Client-exposed environment variable references a sensitive server secret.",
    ),
    RuleDef(
        "INJ-XSS-DANGEROUS-HTML",
        "high",
        "OWASP A03: Injection (XSS)",
        re.compile(r"\b(?:dangerouslySetInnerHTML|v-html)\b|\.innerHTML\s*="),
        "استخدام حقن HTML مباشر قد يؤدي لثغرة XSS إذا لم يُعقم المدخل.",
        "Direct HTML injection sink detected; verify strict sanitization to prevent XSS.",
        exts=CODE_EXTS,
    ),
    RuleDef(
        "INJ-EVAL-EXEC",
        "high",
        "OWASP A03: Code Injection",
        re.compile(r"\b(?:eval|new\s+Function)\s*\("),
        "استخدام eval أو new Function يفتح باباً لتنفيذ كود عشوائي.",
        "Dynamic code execution (eval / new Function) detected.",
        exts=CODE_EXTS,
    ),
    RuleDef(
        "INJ-CMD-SHELL",
        "high",
        "OWASP A03: Command Injection",
        re.compile(r"(?:child_process\.exec\s*\(\s*`[^`]*\$\{|subprocess\.\w+\([^)]*shell\s*=\s*True)"),
        "استدعاء أوامر نظام عبر shell أو سلسلة نصية مركبة قد يسمح بحقن أوامر.",
        "Shell/interpolated command execution detected; risk of command injection.",
        exts=CODE_EXTS,
    ),
    RuleDef(
        "INJ-SQL-INTERPOLATION",
        "critical",
        "OWASP A03: SQL Injection",
        re.compile(
            r"""(?i)(?:`|\bf["'])\s*(?:SELECT|INSERT\s+INTO|UPDATE\s+\w+\s+SET|DELETE\s+FROM)\b[^`"\n]*(?:\$\{|\{)[a-zA-Z0-9_.\[\]]+\}"""
        ),
        "دمج متغيرات مباشرة داخل استعلام SQL بدون استخدام Parameterized Query.",
        "Direct variable interpolation inside SQL query string; use parameterized queries.",
        exts=CODE_EXTS,
    ),
    RuleDef(
        "CFG-TLS-DISABLED",
        "high",
        "OWASP A05 / A02: TLS Verification Disabled",
        re.compile(r"(?:rejectUnauthorized\s*:\s*false|verify\s*=\s*False|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['\"]?0)"),
        "تعطيل التحقق من شهادة SSL/TLS يعرض الاتصال لهجمات التنصت (MITM).",
        "SSL/TLS certificate verification is disabled (MITM risk).",
        exts=CODE_EXTS,
    ),
    RuleDef(
        "CFG-WILDCARD-CORS",
        "medium",
        "OWASP A05 / A01: Permissive CORS",
        re.compile(r"""(?:Access-Control-Allow-Origin["']?\s*[:,]\s*["']\*["']|origin\s*:\s*["']\*["']|CORS_ALLOW_ALL_ORIGINS\s*=\s*True)"""),
        "إعداد CORS مفتوح للجميع (*)؛ تحقق من عدم اقترانه ببيانات حساسة أو Credentials.",
        "Wildcard CORS (*) detected; verify no sensitive data or credentials are exposed.",
        exts=CODE_EXTS,
    ),
    RuleDef(
        "CFG-DEBUG-TRUE",
        "medium",
        "OWASP A05: Security Misconfiguration",
        re.compile(r"^\s*DEBUG\s*=\s*True\b"),
        "تفعيل DEBUG=True قد يكشف تفاصيل النظام في بيئة الإنتاج.",
        "DEBUG=True enabled; ensure debug mode is disabled in production.",
        exts={".py", ".env"},
    ),
    RuleDef(
        "CFG-CSP-WEAK",
        "medium",
        "OWASP A05: Weak CSP Directive",
        re.compile(r"""script-src[^;\n]*['"]unsafe-eval['"]"""),
        "توجيه Content-Security-Policy يسمح بـ 'unsafe-eval' داخل script-src؛ قيّده لبيئة التطوير فقط إن أمكن.",
        "Content-Security-Policy allows 'unsafe-eval' in script-src; restrict to development only if possible.",
        exts=CODE_EXTS | {".json", ".toml", ".yaml", ".yml"},
    ),
    RuleDef(
        "AUTH-CLIENT-STORAGE",
        "medium",
        "OWASP A07 / A01: Client Storage",
        re.compile(r"(?:localStorage|sessionStorage)\.setItem\s*\(\s*[\"'][^\"']*(?:token|jwt|auth|role|admin|password)[^\"']*[\"']"),
        "تخزين توكن مصادقة أو دور مستخدم في تخزين المتصفح (عرضة للسرقة عبر XSS أو التلاعب).",
        "Auth token or role stored in browser storage (vulnerable to XSS theft or tampering).",
        exts=CODE_EXTS,
    ),
]


def t(lang: str, ar: str, en: str) -> str:
    return ar if lang == "ar" else en


def is_test_file(path: Path) -> bool:
    name = path.name.lower()
    parts = {p.lower() for p in path.parts}
    if any(p in parts for p in ("test", "tests", "__tests__", "e2e", "playwright", "cypress")):
        return True
    return bool(re.search(r"(\.test\.|\.spec\.|^test_.*|_test\.py$|_test\.go$)", name))


def mask_line(line: str, is_secret: bool) -> str:
    clean = line.strip()
    if len(clean) > 140:
        clean = clean[:137] + "..."
    if is_secret:
        clean = re.sub(r'(["\'])[^"\']{6,}\1', r'\1[REDACTED]\1', clean)
        clean = re.sub(r"\b(?:AKIA[0-9A-Z]{4})[0-9A-Z]+\b", r"[REDACTED_AWS_KEY]", clean)
        clean = re.sub(r"\b(?:sk|rk)_live_[0-9a-zA-Z]+\b", r"[REDACTED_STRIPE_KEY]", clean)
    return clean


def iter_files(root: Path) -> Iterable[Path]:
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for fname in filenames:
            fpath = Path(dirpath) / fname
            if fpath.resolve() == SELF_PATH:
                continue
            yield fpath


def check_sql_rls(content: str, rel: str, lang: str, findings: list[Finding]) -> None:
    sev_map = SEVERITY_LABELS[lang]
    upper = content.upper()
    if "CREATE TABLE" in upper and "ENABLE ROW LEVEL SECURITY" not in upper:
        findings.append(
            Finding(
                severity_key="high",
                severity=sev_map["high"],
                owasp="OWASP A01 / Supabase RLS",
                rule="DB-MISSING-RLS",
                file=rel,
                line=1,
                message=t(
                    lang,
                    "ملف SQL ينشئ جداول بدون تفعيل Row Level Security (ENABLE ROW LEVEL SECURITY).",
                    "SQL migration creates table(s) without ENABLE ROW LEVEL SECURITY.",
                ),
            )
        )
    if re.search(r"(?i)\bCREATE\s+(?:OR\s+REPLACE\s+)?FUNCTION\b", content) and "SEARCH_PATH" not in upper:
        findings.append(
            Finding(
                severity_key="low",
                severity=sev_map["low"],
                owasp="OWASP A05 / Supabase Security Advisor",
                rule="DB-FUNC-SEARCH-PATH",
                file=rel,
                line=1,
                message=t(
                    lang,
                    "دالة SQL لا تحدد search_path (يُنصح بإضافة SET search_path = public).",
                    "SQL function does not pin search_path (recommended: SET search_path = public).",
                ),
            )
        )
    for idx, line in enumerate(content.splitlines(), start=1):
        if re.search(r"(?i)\b(?:USING|WITH\s+CHECK)\s*\(\s*true\s*\)", line):
            findings.append(
                Finding(
                    severity_key="high",
                    severity=sev_map["high"],
                    owasp="OWASP A01 / Supabase RLS",
                    rule="DB-PERMISSIVE-RLS",
                    file=rel,
                    line=idx,
                    message=t(
                        lang,
                        "سياسة RLS مفتوحة بـ (true)؛ تأكد أن الجدول عام فعلاً وليس للكتابة أو البيانات الخاصة.",
                        "Permissive RLS policy with (true) detected; verify table is intentionally public.",
                    ),
                    snippet=mask_line(line, False),
                )
            )


def check_sensitive_heuristics(fpath: Path, content: str, rel: str, lang: str, findings: list[Finding]) -> None:
    sev_map = SEVERITY_LABELS[lang]
    lower_rel = rel.lower()
    lower_content = content.lower()

    if "webhook" in lower_rel and fpath.suffix.lower() in CODE_EXTS:
        sig_hints = ("signature", "hmac", "constructevent", "x-stripe-signature", "x-hub-signature", "svix", "verify")
        if not any(h in lower_content for h in sig_hints):
            findings.append(
                Finding(
                    severity_key="manual",
                    severity=sev_map["manual"],
                    owasp="OWASP A08 / Payment Integrity",
                    rule="PAY-WEBHOOK-SIG",
                    file=rel,
                    line=1,
                    message=t(
                        lang,
                        "ملف Webhook لا يحتوي مؤشرات واضحة للتحقق التشفيري من التوقيع — يلزم التحقق سطراً بسطر.",
                        "Webhook handler lacks clear signature verification hints — line-by-line review required.",
                    ),
                )
            )

    if any(k in lower_rel for k in ("pay", "checkout", "order", "billing", "invoice", "wallet", "transfer")):
        for idx, line in enumerate(content.splitlines(), start=1):
            if re.search(r"(?:req\.body|request\.json|body)\s*[\[.]\s*['\"]?(?:amount|price|total|discount|role|status)\b", line):
                findings.append(
                    Finding(
                        severity_key="manual",
                        severity=sev_map["manual"],
                        owasp="OWASP A04 / Payment Integrity",
                        rule="PAY-CLIENT-AMOUNT",
                        file=rel,
                        line=idx,
                        message=t(
                            lang,
                            "قراءة قيمة مالية أو حالة حساسة من جسم الطلب — تأكد أن الحساب والتحقق يتمان على السيرفر فقط.",
                            "Financial amount or sensitive status read from request body — verify server-side calculation.",
                        ),
                        snippet=mask_line(line, False),
                    )
                )

    if (
        fpath.suffix.lower() in CODE_EXTS
        and any(k in lower_rel for k in ("/api/", "/routes/", "route.ts", "route.js"))
        and "supabase_service_role_key" in lower_content
    ):
        auth_hints = (
            "getuser(",
            "authorize(",
            "requireauth",
            "requireauthenticateduser",
            "isauthenticated",
            "cron_secret",
            "x-certificate-admin-token",
            "authorization",
            "getserversession",
        )
        if not any(h in lower_content for h in auth_hints):
            findings.append(
                Finding(
                    severity_key="high",
                    severity=sev_map["high"],
                    owasp="OWASP A01: Broken Access Control",
                    rule="AUTH-SERVICE-ROLE-NO-GUARD",
                    file=rel,
                    line=1,
                    message=t(
                        lang,
                        "مسار API يستخدم SUPABASE_SERVICE_ROLE_KEY (يتجاوز RLS) بدون مؤشر واضح للمصادقة — تحقق فوراً من حماية المسار.",
                        "API route uses SUPABASE_SERVICE_ROLE_KEY (bypasses RLS) without clear auth checks — verify route protection immediately.",
                    ),
                )
            )


def scan_project(root: Path, lang: str) -> dict:
    sev_map = SEVERITY_LABELS[lang]
    findings: list[Finding] = []
    inventory = {
        "files_scanned": 0,
        "test_files_count": 0,
        "manifests": [],
        "lockfiles": [],
        "ci_workflows": [],
        "has_env_files": [],
    }

    lockfile_names = {"package-lock.json", "pnpm-lock.yaml", "yarn.lock", "poetry.lock", "Pipfile.lock", "composer.lock", "go.sum"}
    manifest_names = {"package.json", "requirements.txt", "pyproject.toml", "composer.json", "go.mod", "Cargo.toml"}

    for fpath in iter_files(root):
        rel = str(fpath.relative_to(root)).replace("\\", "/")
        fname = fpath.name

        if fname in manifest_names:
            inventory["manifests"].append(rel)
        if fname in lockfile_names:
            inventory["lockfiles"].append(rel)
        if ".github/workflows/" in rel and fname.endswith((".yml", ".yaml")):
            inventory["ci_workflows"].append(rel)

        if fname.startswith(".env") and not any(
            fname.endswith(sfx) for sfx in (".example", ".sample", ".template", ".dist")
        ):
            inventory["has_env_files"].append(rel)
            findings.append(
                Finding(
                    severity_key="critical",
                    severity=sev_map["critical"],
                    owasp="OWASP A02 / A05: Exposed Env File",
                    rule="ENV-COMMITTED",
                    file=rel,
                    line=1,
                    message=t(
                        lang,
                        "ملف بيئة (.env) موجود داخل المشروع؛ تأكد أنه مستبعد في .gitignore ولا يحتوي أسراراً مرفوعة.",
                        "Committed or present .env file found; verify it is gitignored and contains no live secrets.",
                    ),
                )
            )
            continue

        if is_test_file(fpath):
            inventory["test_files_count"] += 1

        ext = fpath.suffix.lower()
        if ext not in ALL_TEXT_EXTS:
            continue

        try:
            if fpath.stat().st_size > MAX_FILE_BYTES:
                continue
            content = fpath.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue

        inventory["files_scanned"] += 1
        lines = content.splitlines()
        in_test = is_test_file(fpath)

        for idx, line in enumerate(lines, start=1):
            for rule in RULES:
                if rule.exts is not None and ext not in rule.exts:
                    continue
                if in_test and not rule.mask_secret:
                    continue
                if rule.pattern.search(line):
                    findings.append(
                        Finding(
                            severity_key=rule.severity_key,
                            severity=sev_map[rule.severity_key],
                            owasp=rule.owasp,
                            rule=rule.rule_id,
                            file=rel,
                            line=idx,
                            message=t(lang, rule.message_ar, rule.message_en),
                            snippet=mask_line(line, rule.mask_secret),
                        )
                    )

        if ext == ".sql":
            check_sql_rls(content, rel, lang, findings)

        if not in_test:
            check_sensitive_heuristics(fpath, content, rel, lang, findings)

    return {
        "scanned_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "lang": lang,
        "target": str(root),
        "inventory": inventory,
        "findings": [asdict(f) for f in findings],
    }


def render_markdown(report: dict, lang: str) -> str:
    inv = report["inventory"]
    findings = report["findings"]
    sev_map = SEVERITY_LABELS[lang]
    sev_order = {k: i for i, k in enumerate(SEVERITY_KEYS)}
    findings_sorted = sorted(findings, key=lambda x: (sev_order.get(x["severity_key"], 9), x["file"], x["line"]))

    counts = {k: 0 for k in SEVERITY_KEYS}
    for f in findings_sorted:
        counts[f["severity_key"]] = counts.get(f["severity_key"], 0) + 1

    none_label = t(lang, "لا يوجد", "None")
    out: list[str] = []
    out.append(t(lang, "# تقرير الفحص الاستاتيكي الأولي — VeriVibe Pro", "# Static Security Pre-Audit Report — VeriVibe Pro"))
    out.append(f"- **{t(lang, 'المسار', 'Target')}:** `{report['target']}`")
    out.append(f"- **{t(lang, 'وقت الفحص (UTC)', 'Scanned At (UTC)')}:** `{report['scanned_at']}`")
    out.append(f"- **{t(lang, 'الملفات المفحوصة', 'Files Scanned')}:** {inv['files_scanned']}")
    out.append(f"- **{t(lang, 'ملفات الاختبارات الآلية المكتشفة', 'Automated Test Files Detected')}:** {inv['test_files_count']}")
    out.append(f"- **{t(lang, 'ملفات التوصيف (Manifests)', 'Manifests')}:** {', '.join(inv['manifests']) or none_label}")
    out.append(f"- **{t(lang, 'ملفات القفل (Lockfiles)', 'Lockfiles')}:** {', '.join(inv['lockfiles']) or none_label}")
    out.append(f"- **{t(lang, 'مسارات CI', 'CI Workflows')}:** {', '.join(inv['ci_workflows']) or none_label}")
    out.append("")
    out.append(t(lang, "## ملخص النتائج", "## Findings Summary"))
    out.append(
        " | ".join(f"{sev_map[k]}: **{counts[k]}**" for k in SEVERITY_KEYS)
    )
    out.append("")

    if inv["test_files_count"] == 0:
        out.append(
            t(
                lang,
                "> **تنبيه هندسي:** لم يتم العثور على ملفات اختبارات آلية (`test`/`spec`/`e2e`). في المشاريع الحساسة يُعد ذلك فجوة جودة وأمان عالية.",
                "> **Engineering Notice:** No automated test files (`test`/`spec`/`e2e`) were detected. For high-stakes systems, missing automated test coverage is a high-priority quality and security gap.",
            )
        )
        out.append("")

    if not findings_sorted:
        out.append(
            t(
                lang,
                "لم يرصد الفحص الاستاتيكي الأولي أي أنماط خطرة معروفة. انتقل الآن للمراجعة اليدوية سطراً بسطر والفحص الحي.",
                "No known high-risk static patterns were flagged. Proceed with line-by-line code review and live verification.",
            )
        )
    else:
        out.append(t(lang, "## تفاصيل المؤشرات المرصودة", "## Detailed Findings"))
        for i, f in enumerate(findings_sorted, start=1):
            out.append(f"### {i}. [{f['severity']}] `{f['rule']}` — {f['owasp']}")
            out.append(f"- **{t(lang, 'الموقع', 'Location')}:** `{f['file']}:{f['line']}`")
            out.append(f"- **{t(lang, 'الملاحظة', 'Note')}:** {f['message']}")
            if f["snippet"]:
                out.append(f"- **{t(lang, 'المقتطف (بعد حجب الأسرار)', 'Snippet (secrets redacted)')}:** `{f['snippet']}`")
            out.append("")

    return "\n".join(out)


def main() -> int:
    parser = argparse.ArgumentParser(description="VeriVibe Pro OWASP & Sensitive Systems Static Pre-Auditor")
    parser.add_argument("target", help="Target project directory path")
    parser.add_argument("--lang", choices=["ar", "en"], default="ar", help="Output language (ar or en)")
    parser.add_argument("--json", action="store_true", help="Output JSON instead of Markdown")
    args = parser.parse_args()

    target_path = Path(args.target).resolve()
    if not target_path.exists() or not target_path.is_dir():
        print(f"Error: target directory not found: {target_path}", file=sys.stderr)
        return 1

    report = scan_project(target_path, args.lang)
    if args.json:
        print(json.dumps(report, ensure_ascii=False, indent=2))
    else:
        print(render_markdown(report, args.lang))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
