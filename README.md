<div align="center">
  <img src="./assets/logo.svg" alt="VeriVibe Logo" width="88" height="88" />
  <h1>VeriVibe Skill — مدقق تطبيقات الذكاء الاصطناعي</h1>
  <p>
    <strong>Agent Skill for Auditing AI-Generated Apps & Websites</strong><br/>
    <a href="https://verivibe-ai.vercel.app/"><strong>Live Web App</strong></a> &bull;
    <a href="./SKILL.md">SKILL.md (العربية)</a> &bull;
    <a href="./SKILL.en.md">SKILL.en.md (English)</a> &bull;
    <a href="https://github.com/albahnasawy/ai-app-auditor">VeriVibe Web &amp; Windows 11 Desktop Repo</a>
  </p>
</div>

---

## العربية

### ما هي VeriVibe Skill؟

**VeriVibe** هو مدقق مستقل لتطبيقات ومواقع مولّدة بالذكاء الاصطناعي. هذا المستودع يحتوي على ملفات الـ **Skill** التي يقرأها وكيل البرمجة (مثل **Claude Code** أو **Codex** أو **Antigravity**)، فيفحص التطبيق فحصاً حقيقياً قبل النشر، ويكتب تقريراً بالعربي البسيط: ما الذي يعمل فعلاً، وما الذي شكله يعمل فقط، وكيف يتصلح مع برومبت إصلاح جاهز.

### العلاقة مع تطبيق الويب وسطح المكتب
- **نسخة الويب الحيّة:** 👉 **[verivibe-ai.vercel.app](https://verivibe-ai.vercel.app/)**
- **مستودع تطبيق الويب وسطح المكتب (Windows 11 Frameless):** 👉 **[albahnasawy/ai-app-auditor](https://github.com/albahnasawy/ai-app-auditor)**
- **هذه الـ Skill:** تكمل عمل التطبيقين داخل وكيل البرمجة عبر تنفيذ الفحوصات المتقدمة الخمسة التي تتطلب تيرمينال ومتصفحاً حقيقياً:
  1. تجربة هجوم حقيقية من التيرمينال بـ `curl` وPlaywright دون قيود CORS.
  2. قراءة مشاريع GitHub الخاصة بعد صلاحية صريحة مكتوبة وتوكن من متغير بيئة فقط.
  3. التحقق الحي أن البيانات تُحفظ فعلاً عبر متصفح Playwright Firefox على شاشة 390 بكسل.
  4. مراجعة كود كاملة سطر بسطر وتتبع تدفق البيانات وسياسات الصفوف (RLS).
  5. إعادة الفحص بعد كل إصلاح وحساب نسبة الجاهزية من جديد بالأدلة.

### المحاور الستة
1. **التشغيل الحقيقي**
2. **الأمان**
3. **حفظ البيانات**
4. **الهوية والتصميم**
5. **الموبايل والعربي RTL (390px)**
6. **الصيانة**

### طريقة التثبيت والاستخدام
1. انسخ ملفات هذا المستودع (`SKILL.md`، `SKILL.en.md`، `skill.yaml`) إلى مجلد الـ skills في أداتك (مثلاً `~/.claude/skills/ai-app-auditor/` أو مجلد مهارات الوكيل الذي تستخدمه).
2. أعط الوكيل رابط التطبيق المنشور أو مسار الريبو المحلي أو رابط GitHub، وسيبدأ الفحص فوراً بالمنهجية الصارمة.

---

## English

### What is VeriVibe Skill?

**VeriVibe** is an independent auditor for AI-generated apps and websites designed for non-coders and builders. Use the live web edition at **[verivibe-ai.vercel.app](https://verivibe-ai.vercel.app/)** or inspect the **Web & Windows 11 Desktop source** in **[albahnasawy/ai-app-auditor](https://github.com/albahnasawy/ai-app-auditor)**. This standalone Skill equips coding agents (Claude Code, Codex, Antigravity) to perform deep terminal, browser, and line-by-line code audits:

1. Real unauthenticated API and admin route probing from the terminal (`curl`) without CORS limits.
2. Private GitHub repository auditing (only with explicit written permission and env-var tokens).
3. Live persistence verification in a real Firefox browser via Playwright at `390px` width.
4. Full line-by-line security, input validation, and Supabase RLS policy review.
5. Mandatory re-verification after every fix before closing any finding.

### Installation
Clone or copy this folder into your agent's skills directory, then provide your live URL, local repo path, or GitHub URL to start an audit.
