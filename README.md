# مدقق تطبيقات مولدة بالذكاء الاصطناعي

# AI-Generated Apps Auditor

الملفات: [SKILL.md](./SKILL.md) — النسخة العربية | [SKILL.en.md](./SKILL.en.md) — النسخة الإنجليزية

Files: [SKILL.md](./SKILL.md) — Arabic version | [SKILL.en.md](./SKILL.en.md) — English version

---

## العربية

### ما هي الـ Skill؟

مدقق مستقل لتطبيقات ومواقع مولدة بالذكاء الاصطناعي. هو ليس تطبيق ويب ولا صفحة عرض، هو ملف تعليمات يقرأه وكيل برمجة مثل Claude أو Codex أو Antigravity، فيفحص التطبيق فحصا حقيقيا قبل النشر، ويكتب تقريرا بالعربي البسيط: ما الذي يعمل فعلا، وما الذي شكله يعمل فقط، وكيف يتصلح.

### لمن تصلح؟

لأي شخص يبني تطبيقا أو موقعا بالذكاء الاصطناعي وليس عنده خبرة بالكود. أنت تعطي المدقق رابط التطبيق الحي أو مسار الريبو، وهو يفحص بدلا منك، ويعطي كل مشكلة دليلها وخطورتها وإجراءها التصحيحي وبرومبت إصلاح جاهز للنسخ يعطى للنموذج الذي بنى التطبيق.

### المحاور الستة

1. التشغيل الحقيقي: هل التطبيق يكمل مهمة كاملة من أول دخول لآخر خطوة، أم يتوقف في المنتصف؟
2. الأمان: هل الواجهات البرمجية وصفحات الأدمن مقفولة على السيرفر، أم مخفية في الواجهة فقط؟
3. حفظ البيانات: هل البيانات تبقى بعد إعادة التحميل وعلى جهاز آخر، أم تضيع؟
4. الهوية والتصميم: هل الألوان والخطوط والشعار ثابتة وتعبر عن صاحب التطبيق، أم تصميم عام يشبه كل القوالب؟
5. الموبايل والعربي RTL: هل يعمل على شاشة 390 بكسل من غير تمرير أفقي، وباتجاه عربي صحيح، وأزرار لمس لا تقل عن 36 بكسل؟
6. الصيانة: هل التعديل في مكان يكسر مكانا آخر، وهل توجد نسخة احتياطية وطريقة تراجع؟

### النقط الخمسة التي نسخة الويب الساكنة لم تقدر عليها

نسخة الويب الساكنة كانت تعرض نتائج فحص سابقة فقط، لأن المتصفح يمنعها من الفحص الحقيقي. الـ Skill تعمل داخل وكيل برمجة، فتقدر على الخمسة:

1. تجربة هجوم حقيقية من التيرمينال بـ curl و Playwright من غير CORS: مناداة API من غير دخول، وتخمين أكواد بحد أقصى 3 محاولات فاشلة، وفتح صفحات أدمن، وفحص حد المحاولات.
2. قراءة مشاريع GitHub الخاصة بعد صلاحية صريحة مكتوبة منك، والريبو المحلي أولا، والتوكن من متغير بيئة فقط ولا يظهر في أي تقرير.
3. التحقق أن البيانات تحفظ بجد: تشغيل التطبيق في متصفح حقيقي Playwright مع Firefox على 390 بكسل، وإدخال بيانات اختبار، وإعادة تحميل، وفحص قاعدة البيانات أو Supabase.
4. مراجعة كود كاملة سطر سطر: تتبع تدفق البيانات، وأسرار مكشوفة، وتحقق أدوار على السيرفر، وسياسات الصفوف في Supabase، والتحقق من المدخلات.
5. إعادة الفحص بعد كل إصلاح بنفس الطريقة الأصلية، ولا تغلق أي نتيجة إلا بعد إعادة اختبار ناجحة، مع تاريخ ووقت لكل نتيجة.

### كيف تستخدمها؟

1. ضع مجلد `ai-app-auditor` الذي فيه `SKILL.md` و `SKILL.en.md` و `skill.yaml` في مجلد الـ skills عندك في الأداة التي تستخدمها، سواء Claude أو Codex أو Antigravity.
2. افتح الوكيل واطلب منه فحص تطبيقك، وأعطه رابط التطبيق الحي أو مسار الريبو المحلي أو لينك GitHub.
3. لو المشروع خاص، أعطه الصلاحية صراحة كتابة، ولو طلب توكن فأعطه إياه من متغير بيئة فقط.
4. استلم التقرير بالعربي البسيط: نسبة الجاهزية، والنتائج مرتبة بالأخطر أولا، وخطة تصحيح، وبرومبت إصلاح جاهز لكل نتيجة.
5. بعد كل إصلاح، اطلب إعادة الفحص بنفس الطريقة، ولا تعتبر النتيجة مغلقة إلا بعد نجاح إعادة الاختبار.

### مثال نتيجة واحدة

المشكلة: بيانات التطبيق التجريبي تضيع بعد إعادة التحميل ولا تظهر على جهاز آخر.

الدليل: الموقع الحي يرجع 200، وصفر `localStorage` وصفر `fetch` وصفر `indexedDB` في الكود المنشور، والبيانات نسخة من بيانات العرض في ذاكرة الصفحة فقط.

الخطورة: عالية.

الإجراء التصحيحي: ابن طبقة حفظ حقيقية على السيرفر أو في قاعدة بيانات قبل أي تجميل، ثم أدخل بيانات اختبار وأعد التحميل وتأكد أنها بقيت، ثم جربها من جهاز آخر.

### قاعدة الحقائق

لا توجد حقائق جاهزة في الـ Skill، وكل حقيقة يجب أن تأتي من فحص حي جديد تنفذه بنفسك، ولا تدعي الـ Skill أي نتيجة إلا بعد فحص حي جديد:

- لا تسجل أي نتيجة عن تطبيق إلا بعد تنفيذ الاختبار عليه بنفسك وكتابة الدليل من الفحص نفسه.
- ملف robots إن وجد سجله كما هو من الفحص الحي ولا تفترض محتواه من قبل.
- تدوير أي توكن إداري لا يتحقق من الخارج أبدا، ويتحقق فقط من لوحة الاستضافة يدويا، وأي نتيجة عنه علمها تحقق يدوي من اللوحة وليست فحصا حيا.

### حدود بصراحة

- الـ Skill تعتمد على التزام النموذج بها وعلى الصلاحية التي تعطيها إياه، ولا تمنع النشر وحدها من غير ربط مع فحص نشر.
- قراءة مشروع خاص تحتاج صلاحيتك الصريحة، ومن غيرها يتوقف الفحص عند هذا الحد.
- تدوير أي توكن إداري لا يتحقق من الخارج، بل من لوحة الاستضافة يدويا فقط.
- اختبار الحفظ الحي يحتاج متصفحا حقيقيا، والدليل من الكود وحده يعلم كدليل كود وليس فحصا حيا.
- النتائج السابقة لها تاريخ، وقد تتغير بعدها، ومن يريد تأكيدا لحظيا يعيد الفحص الحي.

### الملفات

- [SKILL.md](./SKILL.md) — النسخة العربية الكاملة.
- [SKILL.en.md](./SKILL.en.md) — النسخة الإنجليزية الكاملة.
- `skill.yaml` — اسم الـ Skill ووصفها وتصنيفها.

---

## English

### What is this skill?

An independent auditor for AI-generated apps and websites. It is not a web app or a display page. It is an instruction file that a coding agent such as Claude, Codex, or Antigravity reads, then it audits the app with real tests before publishing, and it writes a report in simple language: what really works, what only looks like it works, and how to fix it.

### Who is it for?

For anyone who builds an app or a website with AI and has no coding experience. You give the auditor the live app link or the repo path, it audits instead of you, and it gives every problem its evidence, its severity, its corrective action, and a ready fix prompt to copy and give to the model that built the app.

### The six pillars

1. Real operation: does the app complete a full task from first login to the last step, or does it stop in the middle?
2. Security: are the APIs and the admin pages closed on the server, or only hidden in the interface?
3. Data saving: does the data stay after reload and on another device, or is it lost?
4. Identity and design: are the colors, fonts, and logo fixed and expressive of the app owner, or is it a generic design like every template?
5. Mobile and Arabic RTL: does it work on a 390 pixel screen without horizontal scrolling, with correct Arabic direction, and touch buttons of at least 36 pixels?
6. Maintenance: does a change in one place break another place, and is there a backup and a rollback method?

### The five points the static web version could not do

The static web version only showed previous audit results, because the browser blocks it from real testing. The skill runs inside a coding agent, so it can do all five:

1. A real attack test from the terminal with curl and Playwright, without CORS: calling APIs without login, guessing codes with a maximum of 3 failed attempts, opening admin pages, and testing the attempt limit.
2. Reading private GitHub projects after your explicit written permission, the local repo first, and the token only from an environment variable, never shown in any report.
3. Verifying that data really saves: running the app in a real browser, Playwright with Firefox on 390 pixels, entering test data, reloading, and checking the database or Supabase.
4. A full line by line code review: tracing the data flow, exposed secrets, role checks on the server, Supabase row policies, and input validation.
5. Re-checking after every fix with the same original method, and closing no finding until a successful re-test passes, with a date and time for every finding.

### How to use it

1. Put the `ai-app-auditor` folder that holds `SKILL.md`, `SKILL.en.md`, and `skill.yaml` in the skills folder of the tool you use, whether Claude, Codex, or Antigravity.
2. Open the agent and ask it to audit your app, and give it the live app link or the local repo path or the GitHub link.
3. If the project is private, give permission explicitly in writing. If it asks for a token, give it only from an environment variable.
4. Receive the report in simple language: the readiness percentage, the findings ordered with the most severe first, a correction plan, and a ready fix prompt for every finding.
5. After every fix, ask for a re-check with the same method. Do not treat a finding as closed until the re-test passes.

### One example finding

Problem: the demo app data disappears after reload and does not appear on another device.

Evidence: the live site returns 200, with zero `localStorage`, zero `fetch`, and zero `indexedDB` in the published code, and the data is only a copy of the demo data in the page memory.

Severity: high.

Corrective action: build a real saving layer on the server or in a database before any visual polish, then enter test data, reload, make sure it stayed, then try it from another device.

### The facts rule

No ready facts exist in the skill. Every fact must come from a new live test you run yourself, and the skill claims nothing until a new live test:

- Do not record any finding about an app until you run the test on it yourself and write the evidence from that test itself.
- If a robots file exists, record it as it is from the live test and do not assume its content in advance.
- Admin token rotation is never verified from the outside. It is verified only manually from the hosting dashboard, and any result about it must be labelled as a manual dashboard check, not a live test.

### Honest limits

- The skill depends on the model following it and on the permission you give it, and it does not block publishing alone without a deployment check.
- Reading a private project needs your explicit permission. Without it, the audit stops at that point.
- Admin token rotation is never verified from the outside, only manually from the hosting dashboard.
- A live saving test needs a real browser. Evidence from the code alone is labelled as code evidence, not as a live test.
- Previous results have a date and may change after it. Whoever wants an instant confirmation runs the live test again.

### Files

- [SKILL.md](./SKILL.md) — the full Arabic version.
- [SKILL.en.md](./SKILL.en.md) — the full English version.
- `skill.yaml` — the skill name, description, and category.
