#!/usr/bin/env python3
"""
VeriVibe Pro — Static Security & Readiness Pre-Auditor (OWASP & Sensitive Systems).
Read-only, zero-dependency Python 3 scanner. Never prints raw secret values.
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


@dataclass
class Finding:
    severity: str       # حرجة | عالية | متوسطة | منخفضة | مراجعة يدوية
    owasp: str
    rule: str
    file: str
    line: int
    message: str
    snippet: str = ""


@dataclass
class RuleDef:
    rule_id: str
    severity: str
    owasp: str
    pattern: re.Pattern[str]
    message: str
    mask_secret: bool = False
    exts: set[str] | None = None


RULES: list[RuleDef] = [
    # --- A02: Secrets & Cryptographic Failures ---
    RuleDef(
        "SEC-AWS-KEY",
        "حرجة",
        "OWASP A02: Cryptographic Failures",
        re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
        "مفتاح AWS Access Key ظاهر في الكود.",
        mask_secret=True,
    ),
    RuleDef(
        "SEC-STRIPE-LIVE",
        "حرجة",
        "OWASP A02 / Payment Security",
        re.compile(r"\b(?:sk|rk)_live_[0-9a-zA-Z]{16,}\b"),
        "مفتاح Stripe Live سري مكشوف في الكود.",
        mask_secret=True,
    ),
    RuleDef(
        "SEC-PRIVATE-KEY",
        "حرجة",
        "OWASP A02: Cryptographic Failures",
        re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----"),
        "مفتاح خاص (Private Key) مضمّن داخل الملف.",
        mask_secret=True,
    ),
    RuleDef(
        "SEC-HARDCODED-SECRET",
        "عالية",
        "OWASP A02: Cryptographic Failures",
        re.compile(
            r"""(?i)\b(?:jwt_secret|secret_key|service_role_key|supabase_service_role|api_secret|webhook_secret|db_password)\b\s*[:=]\s*["'][^"'\s]{8,}["']"""
        ),
        "اشتباه في وجود سر أو كلمة مرور مكتوبة مباشرة (Hardcoded) في الكود.",
        mask_secret=True,
        exts=CODE_EXTS | {".json", ".yaml", ".yml", ".toml"},
    ),
    RuleDef(
        "SEC-PUBLIC-SECRET-ENV",
        "حرجة",
        "OWASP A02 / A05",
        re.compile(r"\b(?:NEXT_PUBLIC_|VITE_|REACT_APP_|PUBLIC_)[A-Z0-9_]*(?:SECRET|SERVICE_ROLE|PRIVATE_KEY|JWT_SECRET|DB_PASS)\b"),
        "متغير بيئة مخصص للواجهة الأمامية يحمل اسماً لسر أو مفتاح سيرفر حساس.",
    ),
    # --- A03: Injection & XSS ---
    RuleDef(
        "INJ-XSS-DANGEROUS-HTML",
        "عالية",
        "OWASP A03: Injection (XSS)",
        re.compile(r"\b(?:dangerouslySetInnerHTML|v-html)\b|\.innerHTML\s*="),
        "استخدام حقن HTML مباشر قد يؤدي لثغرة XSS إذا لم يُعقم المدخل.",
        exts=CODE_EXTS,
    ),
    RuleDef(
        "INJ-EVAL-EXEC",
        "عالية",
        "OWASP A03: Code Injection",
        re.compile(r"\b(?:eval|new\s+Function)\s*\("),
        "استخدام eval أو new Function يفتح باباً لتنفيذ كود عشوائي.",
        exts=CODE_EXTS,
    ),
    RuleDef(
        "INJ-CMD-SHELL",
        "عالية",
        "OWASP A03: Command Injection",
        re.compile(r"(?:child_process\.exec\s*\(\s*`[^`]*\$\{|subprocess\.\w+\([^)]*shell\s*=\s*True)"),
        "استدعاء أوامر نظام عبر shell أو سلسلة نصية مركبة قد يسمح بحقن أوامر.",
        exts=CODE_EXTS,
    ),
    RuleDef(
        "INJ-SQL-INTERPOLATION",
        "حرجة",
        "OWASP A03: SQL Injection",
        re.compile(
            r"""(?i)(?:`|\bf["'])\s*(?:SELECT|INSERT\s+INTO|UPDATE\s+\w+\s+SET|DELETE\s+FROM)\b[^`"\n]*(?:\$\{|\{)[a-zA-Z0-9_.\[\]]+\}"""
        ),
        "دمج متغيرات مباشرة داخل استعلام SQL بدون استخدام Parameterized Query.",
        exts=CODE_EXTS,
    ),
    # --- A05: Security Misconfiguration ---
    RuleDef(
        "CFG-TLS-DISABLED",
        "عالية",
        "OWASP A05 / A02: TLS Verification Disabled",
        re.compile(r"(?:rejectUnauthorized\s*:\s*false|verify\s*=\s*False|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['\"]?0)"),
        "تعطيل التحقق من شهادة SSL/TLS يعرض الاتصال لهجمات التنصت (MITM).",
        exts=CODE_EXTS,
    ),
    RuleDef(
        "CFG-WILDCARD-CORS",
        "متوسطة",
        "OWASP A05 / A01: Permissive CORS",
        re.compile(r"""(?:Access-Control-Allow-Origin["']?\s*[:,]\s*["']\*["']|origin\s*:\s*["']\*["']|CORS_ALLOW_ALL_ORIGINS\s*=\s*True)"""),
        "إعداد CORS مفتوح للجميع (*)؛ تحقق من عدم اقترانه ببيانات حساسة أو Credentials.",
        exts=CODE_EXTS,
    ),
    RuleDef(
        "CFG-DEBUG-TRUE",
        "متوسطة",
        "OWASP A05: Security Misconfiguration",
        re.compile(r"^\s*DEBUG\s*=\s*True\b"),
        "تفعيل DEBUG=True قد يكشف تفاصيل النظام في بيئة الإنتاج.",
        exts={".py", ".env"},
    ),
    # --- A07 / Client Storage ---
    RuleDef(
        "AUTH-CLIENT-STORAGE",
        "متوسطة",
        "OWASP A07 / A01: Client Storage",
        re.compile(r"(?:localStorage|sessionStorage)\.setItem\s*\(\s*[\"'][^\"']*(?:token|jwt|auth|role|admin|password)[^\"']*[\"']"),
        "تخزين توكن مصادقة أو دور مستخدم في تخزين المتصفح (عرضة للسرقة عبر XSS أو التلاعب).",
        exts=CODE_EXTS,
    ),
]


def is_test_file(path: Path) -> bool:
    name = path.name.lower()
    parts = {p.lower() for p in path.parts}
    if any(p in parts for p in ("test", "tests", "__tests__", "e2e", "playwright", "cypress")):
        return True
    return bool(
        re.search(r"(\.test\.|\.spec\.|^test_.*|_test\.py$|_test\.go$)", name)
    )


def mask_line(line: str, is_secret: bool) -> str:
    clean = line.strip()
    if len(clean) > 140:
        clean = clean[:137] + "..."
    if is_secret:
        # Redact quoted values and common token prefixes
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


def check_sql_rls(fpath: Path, content: str, rel: str, findings: list[Finding]) -> None:
    upper = content.upper()
    if "CREATE TABLE" in upper and "ENABLE ROW LEVEL SECURITY" not in upper:
        findings.append(
            Finding(
                severity="عالية",
                owasp="OWASP A01 / Supabase RLS",
                rule="DB-MISSING-RLS",
                file=rel,
                line=1,
                message="ملف SQL ينشئ جداول بدون تفعيل Row Level Security (ENABLE ROW LEVEL SECURITY).",
            )
        )
    for idx, line in enumerate(content.splitlines(), start=1):
        if re.search(r"(?i)\b(?:USING|WITH\s+CHECK)\s*\(\s*true\s*\)", line):
            findings.append(
                Finding(
                    severity="عالية",
                    owasp="OWASP A01 / Supabase RLS",
                    rule="DB-PERMISSIVE-RLS",
                    file=rel,
                    line=idx,
                    message="سياسة RLS مفتوحة بـ (true)؛ تأكد أن الجدول عام فعلاً وليس للكتابة أو البيانات الخاصة.",
                    snippet=mask_line(line, False),
                )
            )


def check_sensitive_heuristics(fpath: Path, content: str, rel: str, findings: list[Finding]) -> None:
    lower_rel = rel.lower()
    lower_content = content.lower()

    # Webhook route without signature verification hints
    if "webhook" in lower_rel and fpath.suffix.lower() in CODE_EXTS:
        sig_hints = ("signature", "hmac", "constructevent", "x-stripe-signature", "x-hub-signature", "svix", "verify")
        if not any(h in lower_content for h in sig_hints):
            findings.append(
                Finding(
                    severity="مراجعة يدوية",
                    owasp="OWASP A08 / Payment Integrity",
                    rule="PAY-WEBHOOK-SIG",
                    file=rel,
                    line=1,
                    message="ملف Webhook لا يحتوي مؤشرات واضحة للتحقق التشفيري من التوقيع — يلزم التحقق سطراً بسطر.",
                )
            )

    # Payment/checkout handler trusting client amount/price/total
    if any(k in lower_rel for k in ("pay", "checkout", "order", "billing", "invoice", "wallet", "transfer")):
        for idx, line in enumerate(content.splitlines(), start=1):
            if re.search(r"(?:req\.body|request\.json|body)\s*[\[.]\s*['\"]?(?:amount|price|total|discount|role|status)\b", line):
                findings.append(
                    Finding(
                        severity="مراجعة يدوية",
                        owasp="OWASP A04 / Payment Integrity",
                        rule="PAY-CLIENT-AMOUNT",
                        file=rel,
                        line=idx,
                        message="قراءة قيمة مالية أو حالة حساسة من جسم الطلب — تأكد أن الحساب والتحقق يتمان على السيرفر فقط.",
                        snippet=mask_line(line, False),
                    )
                )


def scan_project(root: Path) -> dict:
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

        # Committed .env check (exclude templates)
        if fname.startswith(".env") and not any(
            fname.endswith(sfx) for sfx in (".example", ".sample", ".template", ".dist")
        ):
            inventory["has_env_files"].append(rel)
            findings.append(
                Finding(
                    severity="حرجة",
                    owasp="OWASP A02 / A05: Exposed Env File",
                    rule="ENV-COMMITTED",
                    file=rel,
                    line=1,
                    message="ملف بيئة (.env) موجود داخل المشروع؛ تأكد أنه مستبعد في .gitignore ولا يحتوي أسراراً مرفوعة.",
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

        # Skip test files for heuristic noise except real secrets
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
                            severity=rule.severity,
                            owasp=rule.owasp,
                            rule=rule.rule_id,
                            file=rel,
                            line=idx,
                            message=rule.message,
                            snippet=mask_line(line, rule.mask_secret),
                        )
                    )

        if ext == ".sql":
            check_sql_rls(fpath, content, rel, findings)

        if not in_test:
            check_sensitive_heuristics(fpath, content, rel, findings)

    return {
        "scanned_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "target": str(root),
        "inventory": inventory,
        "findings": [asdict(f) for f in findings],
    }


def render_markdown(report: dict) -> str:
    inv = report["inventory"]
    findings = report["findings"]
    sev_order = {"حرجة": 0, "عالية": 1, "متوسطة": 2, "منخفضة": 3, "مراجعة يدوية": 4}
    findings_sorted = sorted(findings, key=lambda x: (sev_order.get(x["severity"], 9), x["file"], x["line"]))

    counts = {k: 0 for k in sev_order}
    for f in findings_sorted:
        counts[f["severity"]] = counts.get(f["severity"], 0) + 1

    out: list[str] = []
    out.append("# تقرير الفحص الاستاتيكي الأولي — VeriVibe Pro")
    out.append(f"- **المسار:** `{report['target']}`")
    out.append(f"- **وقت الفحص (UTC):** `{report['scanned_at']}`")
    out.append(f"- **الملفات المفحوصة:** {inv['files_scanned']}")
    out.append(f"- **ملفات الاختبارات الآلية المكتشفة:** {inv['test_files_count']}")
    out.append(f"- **ملفات التوصيف (Manifests):** {', '.join(inv['manifests']) or 'لا يوجد'}")
    out.append(f"- **ملفات القفل (Lockfiles):** {', '.join(inv['lockfiles']) or 'لا يوجد'}")
    out.append(f"- **مسارات CI:** {', '.join(inv['ci_workflows']) or 'لا يوجد'}")
    out.append("")
    out.append("## ملخص النتائج")
    out.append(
        f"- حرجة: **{counts['حرجة']}** | عالية: **{counts['عالية']}** | متوسطة: **{counts['متوسطة']}** | منخفضة: **{counts['منخفضة']}** | تحتاج مراجعة يدوية: **{counts['مراجعة يدوية']}**"
    )
    out.append("")

    if inv["test_files_count"] == 0:
        out.append("> **تنبيه هندسي:** لم يتم العثور على ملفات اختبارات آلية (`test`/`spec`/`e2e`). في المشاريع الحساسة يُعد ذلك فجوة جودة وأمان عالية.")
        out.append("")

    if not findings_sorted:
        out.append("لم يرصد الفحص الاستاتيكي الأولي أي أنماط خطرة معروفة. انتقل الآن للمراجعة اليدوية سطراً بسطر والفحص الحي.")
    else:
        out.append("## تفاصيل المؤشرات المرصودة")
        for i, f in enumerate(findings_sorted, start=1):
            out.append(f"### {i}. [{f['severity']}] `{f['rule']}` — {f['owasp']}")
            out.append(f"- **الموقع:** `{f['file']}:{f['line']}`")
            out.append(f"- **الملاحظة:** {f['message']}")
            if f["snippet"]:
                out.append(f"- **المقتطف (بعد حجب الأسرار):** `{f['snippet']}`")
            out.append("")

    return "\n".join(out)


def main() -> int:
    parser = argparse.ArgumentParser(description="VeriVibe Pro OWASP & Sensitive Systems Static Pre-Auditor")
    parser.add_argument("target", help="Target project directory path")
    parser.add_argument("--json", action="store_true", help="Output JSON instead of Markdown")
    args = parser.parse_args()

    target_path = Path(args.target).resolve()
    if not target_path.exists() or not target_path.is_dir():
        print(f"Error: target directory not found: {target_path}", file=sys.stderr)
        return 1

    report = scan_project(target_path)
    if args.json:
        print(json.dumps(report, ensure_ascii=False, indent=2))
    else:
        print(render_markdown(report))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
