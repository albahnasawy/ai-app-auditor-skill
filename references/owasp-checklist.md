# قائمة الفحص الأمني الشامل — OWASP Web & API Top 10 + BaaS

مرجع عملي لتدقيق أي تطبيق ويب أو واجهة برمجية (API) قبل النشر. كل بند يُفحص بالدليل الفعلي (ملف وسطر أو طلب HTTP وكود رد)، ولا يُغلق إلا بإثبات.

---

## 1. OWASP Top 10 — تطبيقات الويب

### A01: Broken Access Control (كسر التحكم في الصلاحيات)
- **التحقق على السيرفر:** كل عملية قراءة/إنشاء/تعديل/حذف تتحقق من هوية المستخدم ودوره وصلاحيته على السيرفر، وليس عبر إخفاء الأزرار في الواجهة فقط.
- **IDOR / التصعيد الأفقي:** هل يستطيع المستخدم A قراءة أو تعديل أو حذف سجل يخص المستخدم B بمجرد تغيير `id` في الرابط أو الـ Body؟
- **التصعيد الرأسي:** هل يستطيع مستخدم عادي استدعاء مسار أدمن أو مشرف (`/admin`, `/api/admin/...`)؟
- **CORS:** تجنب `Access-Control-Allow-Origin: *` مع `Access-Control-Allow-Credentials: true`، وحدد النطاقات المسموح بها صراحةً.
- **CSRF:** للجلسات المعتمدة على Cookies، تحقق من `SameSite=Lax/Strict` ورموز CSRF أو التحقق من `Origin`/`Referer`.
- **تعديل المسار (Path Traversal):** تحقق من عدم تمرير أسماء ملفات من المستخدم مباشرة إلى نظام الملفات (`../`).

### A02: Cryptographic Failures (إخفاقات التشفير وحماية الأسرار)
- **النقل الآمن:** إجبار HTTPS/TLS في الإنتاج، وعدم وجود روابط HTTP صريحة لبيانات حساسة.
- **تجزئة كلمات المرور:** استخدام `Argon2id` أو `bcrypt` أو `scrypt` (رفض `MD5` أو `SHA1` أو `SHA256` بلا salt أو التخزين النصي).
- **إدارة الأسرار:** لا مفاتيح API خاصة، ولا كلمات مرور، ولا `JWT_SECRET`، ولا `service_role` داخل الكود أو ملفات `.env` مرفوعة لـ Git أو متغيرات الواجهة (`NEXT_PUBLIC_*`, `VITE_*`).
- **تشفير البيانات الحساسة في السكون (At Rest):** تشفير الحقول فائقة الحساسية (أرقام قومية، حسابات بنكية، مفاتيح تكامل) وعدم كشفها في الاستجابات.

### A03: Injection (الحقن)
- **SQL / NoSQL Injection:** استخدام الاستعلامات المعلّمة (Parameterized Queries / Prepared Statements) أو ORM آمن؛ منع دمج مدخلات المستخدم داخل سلاسل SQL (`SELECT ... ${var}` أو `f"SELECT ... {var}"`).
- **XSS (Cross-Site Scripting):** فحص استخدام `dangerouslySetInnerHTML`، `innerHTML`، `document.write`، `v-html`؛ التأكد من التعقيم (Sanitization مثل DOMPurify) عند الضرورة فقط.
- **Command / Code Injection:** حظر تمرير مدخلات غير موثوقة إلى `eval`، `new Function`، `exec`، `shell=True`، أو `child_process.exec`.
- **Open Redirect:** التحقق من معاملات إعادة التوجيه (`redirect`, `next`, `callbackUrl`) وحصرها في مسارات داخلية أو نطاقات موثوقة.

### A04: Insecure Design (التصميم غير الآمن)
- **منطق الأعمال (Business Logic):** فحص القفز على مراحل العملية (تجاوز الدفع، تغيير الحالة مباشرة إلى `approved` أو `paid` من الواجهة).
- **حدود المعدل (Rate Limiting):** حماية نقاط الدخول، إعادة تعيين كلمة المرور، رموز التحقق OTP، الدفع، ورفع الملفات من الإغراق والتخمين.
- **حدود الثقة (Trust Boundaries):** عدم الوثوق بأي قيمة أمنية أو مالية قادمة من العميل (`role`, `isAdmin`, `price`, `discount`, `tenantId`, `userId`).

### A05: Security Misconfiguration (سوء الإعدادات الأمنية)
- **وضع التطوير (Debug):** تعطيل `DEBUG=True`، أدوات التطوير، ورسائل Stack Trace التفصيلية في الإنتاج.
- **رؤوس الأمان (Security Headers):** التحقق من وجود وإعداد:
  - `Content-Security-Policy` (CSP)
  - `Strict-Transport-Security` (HSTS)
  - `X-Content-Type-Options: nosniff`
  - `X-Frame-Options: DENY` أو `SAMEORIGIN` (أو `frame-ancestors` في CSP)
  - `Referrer-Policy`
- **ملفات ومجلدات مكشوفة:** التأكد من عدم كشف `.git/`, `.env`, `phpinfo`, لوحات تصحيح الأخطاء، أو قوائم المجلدات.

### A06: Vulnerable and Outdated Components (المكونات الضعيفة والقديمة)
- فحص ملفات القفل (`package-lock.json`, `pnpm-lock.yaml`, `yarn.lock`, `poetry.lock`, `requirements.txt`).
- تشغيل فحص الثغرات المعروفة (`npm audit`, `pip-audit`, `composer audit`) وتوثيق أي ثغرة `High` أو `Critical`.

### A07: Identification and Authentication Failures (إخفاقات الهوية والمصادقة)
- **Cookies الجلسة:** وجود `HttpOnly`, `Secure`, `SameSite` وتجديد معرف الجلسة بعد تسجيل الدخول.
- **JWT:** التحقق من الخوارزمية (منع `alg: none`)، قوة سر التوقيع، فحص `exp` (انتهاء الصلاحية)، وعدم تخزين التوكنات الحساسة في `localStorage` قدر الإمكان.
- **الحماية من التخمين:** قفل مؤقت أو تأخير تدريجي أو Rate Limiting على تسجيل الدخول وOTP.
- **استعادة كلمة المرور:** رموز إعادة التعيين عشوائية قوية، قصيرة العمر، وتُستخدم لمرة واحدة فقط.

### A08: Software and Data Integrity Failures (إخفاقات سلامة البيانات والبرمجيات)
- **Webhooks غير موقّعة:** التحقق التشفيري من توقيع أي Webhook (مدفوعات، مصادقة، مزامنة).
- **الاعتماديات وCI/CD:** التأكد من عدم تحميل سكربتات خارجية غير موثوقة، ومنع التحويل غير الآمن للكائنات (Unsafe Deserialization مثل `pickle.loads` على بيانات خارجية).

### A09: Security Logging and Monitoring Failures (نقص التسجيل والمراقبة)
- تسجيل أحداث المصادقة الفاشلة والناجحة، تغييرات الصلاحيات، العمليات الإدارية، والعمليات المالية مع الطابع الزمني ومعرّف الفاعل.
- **منع تسريب الأسرار في السجلات:** لا يُطبع في الـ logs أي كلمة مرور، توكن، مفتاح API، أو بيانات دفع/هوية كاملة.

### A10: Server-Side Request Forgery — SSRF
- أي Endpoint يستقبل رابطاً من المستخدم لجلب صورة أو Webhook أو PDF يجب أن يتحقق من البروتوكول (`https` فقط غالباً)، ويمنع النطاقات الداخلية وعناوين Metadata (`127.0.0.1`, `10.0.0.0/8`, `169.254.169.254`, `::1`).

---

## 2. نقاط OWASP API Security الحاسمة
- **API1 — BOLA (Broken Object Level Authorization):** التحقق من ملكية الكائن في كل Endpoint يستقبل معرّف كائن.
- **API3 — BOPLA / Mass Assignment:** عدم تمرير `req.body` مباشرة إلى `insert`/`update` في قاعدة البيانات؛ استخدم قائمة حقول مسموح بها (Allowlist / Schema validation مثل Zod أو Pydantic) لمنع تعديل حقول مثل `role` أو `balance` أو `verified`.
- **API4 — Unrestricted Resource Consumption:** فرض `pagination` (`limit` أقصى)، حد أقصى لحجم الطلب والملفات المرفوعة، ومهلة زمنية (Timeouts) للاستعلامات والاتصالات الخارجية.
- **API5 — BFLA (Broken Function Level Authorization):** فصل مسارات المستخدم عن مسارات الأدمن والمشرف والتحقق من الدور في كل دالة/مسار.

---

## 3. قواعد قواعد البيانات والخدمات السحابية (Supabase / Firebase / SQL)
- **Supabase RLS:**
  - كل جدول يحتوي بيانات مستخدمين أو بيانات حساسة يجب أن يكون عليه `ALTER TABLE ... ENABLE ROW LEVEL SECURITY`.
  - رفض السياسات المفتوحة مثل `USING (true)` أو `WITH CHECK (true)` لغير الجداول العامة الصريحة.
  - التأكد أن مفتاح `service_role` لا يظهر أبداً في كود الواجهة أو حزمة البناء الأمامية.
- **Firebase / Firestore Rules:**
  - رفض `allow read, write: if true;` أو التحقق من `request.auth != null` فقط بدون فحص ملكية السجل (`resource.data.userId == request.auth.uid`) أو مخطط الحقول (`hasOnly`).

---

## 4. ضوابط الفحص الحي الآمن من التيرمينال (`curl` / المتصفح)
- اقرأ كود الواجهة أو وثائق الـ API أولاً لتفهم الحقول المتوقعة بدل إرسال حمولات عشوائية.
- التزم باختبارات غير هدامة، وبحد أقصى **3 محاولات فاشلة** عند التحقق من حدود التخمين حتى لا تتسبب في حجب أو تعطيل الخدمة الحية.
- لا تُسجّل صفحة تسجيل دخول تُرجع `200 OK` كثغرة لمجرد أنها تفتح؛ الثغرة هي **ظهور بيانات محمية أو تسريب معلومات/مفاتيح** في الـ HTML أو الـ API دون تسجيل دخول.
- إذا تعذر التحقق من حد المعدل بسبب سقف المحاولات المسموح، سجل ذلك صراحة كفحص جزئي وليس إخفاقاً أو نجاحاً مفترضاً.
