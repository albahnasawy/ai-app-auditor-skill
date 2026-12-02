<div align="center">
  <img src="./assets/logo.svg" alt="VeriVibe Pro Logo" width="88" height="88" />
  <h1>VeriVibe Pro — مدقق OWASP والأنظمة الحساسة</h1>
  <p>
    <strong>OWASP Web &amp; API + Sensitive Systems Auditing Tool &amp; Agent Skill</strong><br/>
    <a href="https://verivibe-ai.vercel.app/"><strong>Live Web App</strong></a> &bull;
    <a href="./SKILL.md">SKILL.md (العربية)</a> &bull;
    <a href="./SKILL.en.md">SKILL.en.md (English)</a> &bull;
    <a href="./references/owasp-checklist.md">OWASP Checklist</a> &bull;
    <a href="./references/sensitive-systems-checklist.md">Sensitive Systems Guide</a> &bull;
    <a href="https://github.com/albahnasawy/ai-app-auditor">VeriVibe Web &amp; Windows 11 Desktop Repo</a>
  </p>
</div>

---

## العربية

### ما هي VeriVibe Pro؟

**VeriVibe Pro** هي أداة ومهارة تدقيق أمني وتشغيلي متكاملة لوكلاء البرمجة (**Antigravity**، **Claude Code**، **Codex**)، مطوّرة وفق معايير **OWASP Web & API Top 10** ومخصصة للمشاريع العادية والمشاريع الحساسة (المدفوعات، البيانات المالية والحكومية، الصلاحيات المعقدة وتعدد المستأجرين).

> **الشفافية والحدود الهندسية:** تمثل هذه الأداة **خط دفاع أول قوياً** قبل النشر، وتتحقق أيضاً من وجود الاختبارات الآلية. في الأنظمة الإنتاجية الحساسة والمنظّمة (المدفوعات، القطاع المالي/الحكومي)، لا تغني وحدها عن اختبارات الوحدة والتكامل والـ E2E الشاملة ولا عن اختبار اختراق ومراجعة امتثال خارجية مستقلة (External Pentest / PCI-DSS / ISO).

### محتويات المستودع
- [`SKILL.md`](./SKILL.md) — المنهجية الكاملة بالعربية (متوافقة مع Antigravity YAML Frontmatter).
- [`SKILL.en.md`](./SKILL.en.md) — النسخة الإنجليزية الكاملة.
- [`scripts/static_audit.py`](./scripts/static_audit.py) — أداة فحص استاتيكي آلية (Python 3 بدون اعتماديات خارجية) تفحص الأسرار المكشوفة (مع حجبها تلقائياً)، حقن XSS/SQL/Command، إعدادات TLS/CORS، تخزين التوكنات، سياسات Supabase RLS، مؤشرات Webhooks والدفع، وجرد الاختبارات الآلية.
- [`references/owasp-checklist.md`](./references/owasp-checklist.md) — مرجع OWASP Web & API Top 10 وRLS وضوابط الفحص الحي الآمن.
- [`references/sensitive-systems-checklist.md`](./references/sensitive-systems-checklist.md) — دليل تدقيق المدفوعات، البيانات المالية/الحكومية (PII)، الصلاحيات المعقدة (RBAC/ABAC/Multi-Tenancy)، والاختبارات الآلية.
- [`skill.yaml`](./skill.yaml) — بيانات تعريف المهارة.

### المحاور السبعة للتدقيق
1. **التشغيل الحقيقي وحفظ البيانات الحي** (اختبار فعلي وإعادة تحميل عبر المتصفح/Playwright).
2. **الأمان الشامل وفق OWASP Web & API Top 10** (التحقق من الصلاحيات، التشفير، الحقن، الجلسات/JWT، رؤوس الأمان، SSRF، وRLS).
3. **تدقيق المشاريع الحساسة (`High-Stakes`)** (المدفوعات والـ Webhooks وIdempotency، حماية PII والملفات، عزل المستأجرين وMaker-Checker).
4. **الموبايل واللغات والاتجاه (`RTL / LTR & i18n — 390px`)** (قياس التمرير الأفقي، أبعاد أزرار اللمس، وسلامة العربية والإنجليزية وأي لغة أو تطبيق متعدد اللغات).
5. **الهوية والتصميم وتجربة الأخطاء** (وضوح الأخطاء دون تسريب Stack Traces).
6. **الاختبارات الآلية وسلسلة التوريد والصيانة** (`Unit` / `Integration` / `E2E`، فحص الاعتماديات، النسخ الاحتياطي والتراجع).
7. **إعادة الفحص الإلزامية بعد كل إصلاح** (عدم إغلاق أي نتيجة إلا بالدليل وإعادة حساب نسبة الجاهزية).

### التثبيت والتشغيل

#### 1. التثبيت العالمي في Antigravity
```bash
git clone https://github.com/albahnasawy/ai-app-auditor-skill.git ~/.gemini/config/skills/ai-app-auditor
```
*(وعلى Windows PowerShell: استبدل `~` بـ `$env:USERPROFILE`)*

#### 2. تشغيل أداة الفحص الاستاتيكي مباشرة (اختياري)
```bash
# بالعربية (الافتراضي):
python scripts/static_audit.py /path/to/your/project --lang ar
# بالإنجليزية:
python scripts/static_audit.py /path/to/your/project --lang en
# بصيغة JSON:
python scripts/static_audit.py /path/to/your/project --json
```

#### 3. الاستدعاء داخل أي مشروع
افتح المشروع في محادثة جديدة واكتب مثلاً:
- `شغّل مهارة ai-app-auditor كمشروع حساس على المشروع الحالي وافحص المدفوعات والصلاحيات وفق OWASP والاختبارات الآلية.`
- `استخدم VeriVibe Pro لفحص الرابط https://example.com مع اختبار الموبايل RTL 390px.`

---

## English

### What is VeriVibe Pro?

**VeriVibe Pro** is an OWASP-aligned security and operational pre-launch auditing tool and agent skill for **Antigravity**, **Claude Code**, and **Codex**, built for both standard apps and **high-stakes systems** (payments, financial/government PII, and complex RBAC/multi-tenant permissions).

> **Engineering Honesty:** VeriVibe Pro serves as a rigorous **first line of defense** before release and explicitly audits automated test coverage. For regulated production systems (payments, financial, or government platforms), it complements—rather than replaces—comprehensive Unit/Integration/E2E test suites and independent external penetration testing / compliance audits.

### Repository Structure
- [`SKILL.md`](./SKILL.md) / [`SKILL.en.md`](./SKILL.en.md) — Core skill instructions (Arabic & English) with Antigravity YAML frontmatter.
- [`scripts/static_audit.py`](./scripts/static_audit.py) — Zero-dependency Python 3 static pre-auditor with `--lang ar|en` support (secrets with automatic masking, OWASP injection sinks, TLS/CORS misconfigurations, client storage flags, SQL/Supabase RLS gaps, payment/webhook tampering heuristics, and test/lockfile/CI inventory).
- [`references/owasp-checklist.md`](./references/owasp-checklist.md) — Actionable OWASP Web & API Top 10, BaaS rules, and safe live probing guidelines.
- [`references/sensitive-systems-checklist.md`](./references/sensitive-systems-checklist.md) — Deep-audit playbook for Payments/FinTech, Government/Financial PII, Complex RBAC/Multi-Tenancy, and Automated Testing gates.

### Installation & Usage
```bash
git clone https://github.com/albahnasawy/ai-app-auditor-skill.git ~/.gemini/config/skills/ai-app-auditor
```
Run standalone static scan:
```bash
python ~/.gemini/config/skills/ai-app-auditor/scripts/static_audit.py /path/to/project --lang en
```
Or ask your coding agent in any workspace (in English, Arabic, or any language):
- `Run ai-app-auditor (High-Stakes mode) on this project and audit payments, RBAC, OWASP Top 10, i18n/RTL-LTR at 390px, and automated test coverage.`
