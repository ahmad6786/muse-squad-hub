# ⚡ Muse Squad Hub — دليل التشغيل وبناء الـ APK من التليفون (مجاناً 100%)

هذا المجلد يحتوي على الكود الكامل لتطبيق **Muse Squad Hub** الذي يجمع بين:
* **حسابات Meta Muse** (تصحى بـ Zero-Token Hooks كل 20 ثانية)
* **حساب Instinct** (يصحى بـ Email Push فوري عبر Gmail)
* **عدة مفاتيح Gemini API** (تفريغ الفويس المصري، الإشراف، تحليل الصور والفيديو، Nano Banana، وتدوير تلقائي عند انتهاء الكوتا)
* **تخزين Cloudflare R2 المجاني** (10 GB/شهر للملفات والصور والفيديو والفويس)

---

## الخطوة 1: رفع الكود على GitHub من التليفون
1. أنشئ مستودعاً (Repository) جديداً على حسابك في GitHub (اجعله Private).
2. فك ضغط هذا الملف وارفع ملفاته إلى المستودع (من متصفح التليفون أو تطبيق GitHub).

## الخطوة 2: تشغيل السيرفر مجاناً على Cloudflare
1. ادخل على [dash.cloudflare.com](https://dash.cloudflare.com/) من متصفح التليفون.
2. أنشئ قاعدة بيانات **D1** باسم `muse-squad-db` وانسخ الـ `database_id` وضعه في `wrangler.toml`، ثم نفّذ محتوى ملف `schema.sql` في تبويب Console داخل D1.
3. أنشئ **R2 Bucket** باسم `muse-squad-media`.
4. من **Workers & Pages ← Create ← Import a repository** اختر مستودع GitHub الخاص بك واضغط **Deploy**.
5. *(اختياري)* من **Settings ← Variables & Secrets** أضف:
   * `APP_ADMIN_PIN`: رقم سري لحماية لوحة التحكم.
   * `RESEND_API_KEY`: مفتاح مجاني من [resend.com](https://resend.com/) إذا كنت ستستخدم إيقاظ Instinct الفوري عبر Gmail.

## الخطوة 3: استخراج ملف الـ APK للتثبيت على أندرويد (طريقتان مجانيتان)
* **الطريقة الأسرع (دقيقتان — PWABuilder):** افتح [pwabuilder.com](https://www.pwabuilder.com/) من متصفح تليفونك، الصق رابط تطبيقك على Cloudflare (`https://muse-squad-hub.xxx.workers.dev`)، واضغط **Package For Stores ← Android ← Download** لتحميل الـ APK وتثبيته.
* **الطريقة التلقائية (GitHub Actions):** افتح تبويب **Actions** في مستودعك على GitHub، اختر **Build Muse Squad Hub Android APK**، اضغط **Run workflow**، الصق رابط تطبيقك على Cloudflare، وبعد 3 دقائق حمّل ملف `MuseSquadHub-APK` وثبّته على تليفونك.

## الخطوة 4: ربط حسابات Muse و Instinct و Gemini
افتح التطبيق من تليفونك ← اذهب لتبويب **الحسابات (Accounts)**:
1. أضف مفاتيح **Gemini API** وحدد وظائف كل مفتاح.
2. أضف حسابات **Muse** و **Instinct** وسيقوم التطبيق تلقائياً بتوليد **برومبت الربط الجاهز** لكل حساب لتنسخه وتلصقه مرة واحدة في شات الحساب.
3. راجع ملفَي `plan.md` و `prompts.md` المرفقين داخل هذا الـ ZIP لجميع تفاصيل المعمارية والـ 14 برومبت تخصص.
