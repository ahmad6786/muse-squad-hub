# الخطة النهائية لتطبيق Muse Squad Hub (APK مجاني بالكامل من التليفون)

الخطة التنفيذية النهائية والمؤكَّدة تقنياً لبناء تطبيق أندرويد (**Muse Squad Hub**) يجمع بين **عدة حسابات Meta Muse** + **حساب Instinct** + **عدة مفاتيح Gemini API** في واجهة واحدة بنظام **الجروبات والتخصصات**، مع **صفر هدر في التوكنز وقت الانتظار**، ودعم **الفويس، الصور، الفيديو، والملفات**، واستضافة مجانية 100% بدون الحاجة لجهاز كمبيوتر.

---

## 1. المعمارية النهائية المؤكَّدة (3 محركات ذكاء في تطبيق واحد بصفر هدر)

تعمل المنصات الثلاث معاً عبر **سيرفر وسيط مجاني على Cloudflare Workers** بدون أي اتصال مباشر بين الحسابات، وبأفضل آلية إيقاظ مؤكَّدة لكل منصة:

| المنصة | آلية الإيقاظ (صفر هدر توكنز) | طريقة تبادل المهام | سرعة الاستجابة | أفضل دور في التطبيق |
| :--- | :--- | :--- | :--- | :--- |
| **Meta Muse** (عدة حسابات) | **Hook** يراقب `GET /ping/:id` كل 20 ثانية (bash/curl — **صفر LLM tokens**، محفوظ ويستعيد حالته تلقائياً بعد إعادة تشغيل الـ VM) + Cron احتياطي كل 4 ساعات | Custom Connector (`Authorization: Bearer`) بصلاحية **Allow** | ~20–40 ثانية | كتابة الأكواد والملفات داخل Linux VM، التعديل الجراحي، الترجمة، والبحث |
| **Instinct** | **Push فوري عبر إيميل تنبيه مجاني** يرسله السيرفر لـ Gmail المرتبط بـ Instinct (عبر Resend أو Brevo المجانية) | HTTPS REST API (`Authorization: Bearer` محفوظ في Vault) | شبه فورية (لحظة وصول الإيميل) | مشرف/مراجع ثانٍ، مقارنة حلول، أو Worker مستقل يعمل تلقائياً |
| **Gemini API** (عدة مفاتيح) | اتصال HTTPS مباشر من السيرفر مع **تدوير تلقائي (Auto-Rotation)** عند انتهاء الكوتا المجانية | Google AI Studio API Key (Free Tier لكل حساب) | فورية (1–3 ثوانٍ) | تفريغ الفويس المصري، الإشراف، تحليل الصور والفيديو والـ PDF، توليد الصور (Nano Banana)، وتوليد الفيديو |

---

## 2. البنية التحتية المجانية 100% (بدون كمبيوتر)

| المكون | الخدمة المجانية | الحد المجاني | الوظيفة |
| :--- | :--- | :--- | :--- |
| السيرفر وقاعدة البيانات | [Cloudflare Workers](https://workers.cloudflare.com/) + D1 (SQLite) | 100,000 طلب/يوم + SQL مجاني | إدارة الجروبات، المهام، روابط `/ping`، والتوجيه |
| تخزين الوسائط والملفات | [Cloudflare R2](https://developers.cloudflare.com/r2/pricing/) | 10 GB + 1M رفع + 10M قراءة/شهر (Zero Egress) | حفظ الفويس، الصور، الفيديو، وملفات الكود الناتجة |
| إرسال إيميل إيقاظ Instinct | Resend أو Brevo (Free Tier) | آلاف الإيميلات المجانية شهرياً | إرسال إيميل تنبيه فوري لـ Gmail المرتبط بـ Instinct |
| واجهة التطبيق + APK | PWA (Cyber-Bento) + [PWABuilder](https://www.pwabuilder.com/) أو GitHub Actions | مجاني 100% من متصفح التليفون | إنتاج ملف `.apk` وتثبيته مباشرة على أندرويد |

---

## 3. تصميم الجروبات، تعدد الحسابات، والوسائط

### أوضاع التشغيل المرنة داخل أي جروب
* **وضع القائد والفريق (Leader + Workers):** ترسل الطلب لقائد الجروب (Muse أو Gemini)، فيقسّمه على المساعدين، يمرّره للمراجع، ثم يجمعلك النتيجة النهائية.
* **وضع الثنائي أو المجموعة الفرعية (Direct Multi-Target):** تختار من شريط الشات حسابين محددين فقط (مثلاً `@Muse-Coder1 + @Muse-Coder2` أو `@Muse-Coder + @Instinct-Reviewer`) لتكلمهما معاً مباشرة بدون إيقاظ باقي الجروب.
* **وضع المشرف المختلف (Cross-Model Advisor):** تضع **Gemini** أو **Instinct** كمراجع مستقل فوق مخرجات حسابات **Muse** لتقييم الحلول أو دمج أفضل ما فيها.

### تخصيص مفاتيح Gemini API المتعددة
عند إضافة كل مفتاح من [Google AI Studio](https://aistudio.google.com/docs/pricing) في التطبيق، تختار له المهام والموديل من [موديلات Gemini API](https://aistudio.google.com/docs/models):
* **تفريغ الفويس المصري:** `gemini-helium` أو `gemini-transcribe-live-1` (يحوّل صوتك لنص دقيق قبل إرساله لميوز).
* **الإشراف والقيادة والتحليل:** `gemini-helium` (مراجعة الأكواد، تحليل الصور والفيديو والـ PDF).
* **توليد وتعديل الصور:** Nano Banana (`gemini-2.5-flash-image` / `gemini-3-pro-image`).
* **توليد مقاطع فيديو قصيرة:** `gemini-omni-1.2-flash`.

### المدخلات والمخرجات في شاشة التطبيق
* **المدخلات:** نص مع اختيار المستهدف + **تسجيل فويس** (يُفرّغ تلقائياً بـ Gemini) + **مرفقات** (صور، فيديو، PDF، ملفات كود و ZIP مرفوعة على R2).
* **المخرجات:** نص Markdown منسّق + صناديق كود بزر **Copy** + بطاقات قابلة للفتح لكل Worker + معاينة وتحميل مباشر للصور والملفات الناتجة.
* **الثيم البصري:** Cyber-Bento داكن (`#0e0e0e` خلفية، `#16161a` بطاقات بحواف `15px`، `#8B5CF6` لون أساسي).

---

## 4. قاعدة البيانات ونقاط الاتصال (Cloudflare D1 + REST API)

### جداول قاعدة البيانات (D1 — SQLite)

| الجدول | الأعمدة الأساسية | الوظيفة |
| :--- | :--- | :--- |
| `agent_accounts` | `id`, `provider` (`muse`/`instinct`), `label`, `role_template`, `custom_prompt`, `api_key_hash`, `ping_version`, `wake_email`, `last_seen` | حفظ حسابات Muse و Instinct ومؤشر الـ Ping أو إيميل الإيقاظ |
| `gemini_keys` | `id`, `label`, `api_key_enc`, `capabilities_json`, `model_map_json`, `daily_status` | حفظ مفاتيح Gemini المتعددة ووظيفة كل مفتاح والتدوير التلقائي |
| `groups` | `id`, `name`, `category`, `leader_type`, `leader_id`, `advisor_id`, `created_at` | الجروبات وتحديد القائد والمشرف لكل جروب |
| `group_members` | `group_id`, `member_type`, `member_id`, `role_label`, `role_prompt` | ربط الأعضاء بالجروب (مع السماح بتكرار نفس التخصص لأكثر من حساب) |
| `tasks` | `id`, `group_id`, `parent_task_id`, `target_ids_json`, `assigned_to`, `input_text`, `media_urls_json`, `status`, `result_md`, `output_files_json`, `lease_until`, `idempotency_key` | إدارة المهام الذرّية (Atomic Claiming) ومنع التكرار وحفظ النتائج |

### نقاط الاتصال الأساسية (Endpoints)
* `GET /ping/:account_id` — عام بدون مفتاح (لـ Muse Hook فقط): يُرجع `{"version": 42, "pending": 1}` بدون أي محتوى مهام.
* `POST /api/groups/:group_id/messages` — من تطبيق التليفون (نص / فويس / مرفقات R2): يفرّغ الفويس بـ Gemini عند الحاجة، ينشئ المهمة، ويرفع `ping_version` لحسابات Muse أو يرسل إيميل Push لـ Instinct.
* `GET /api/accounts/:account_id/next-task` — محمي بـ `Authorization: Bearer`: يسحب أقدم مهمة `pending` بحجز ذرّي (Atomic Lease 15 دقيقة) لمنع التكرار عند تعدد الإيقاظ.
* `POST /api/tasks/:task_id/delegate` — محمي (للـ Leader): ينشئ مهام فرعية للـ Workers ويوجه الإيقاظ لكل حساب حسب نوعه.
* `POST /api/tasks/:task_id/complete` — محمي (Idempotent): يرفع النتيجة وروابط الملفات الناتجة، ويوقظ الـ Leader أو الـ Advisor عند اكتمال المهام الفرعية.
* `POST /api/media/upload` — يرفع الفويس أو الصور أو الفيديو أو الملفات إلى Cloudflare R2 ويُرجع رابطها.

---

## 5. ضوابط الأمان والاستقرار

* **عزل الصلاحيات:** قراءة المهام ورفع النتائج (`GET /next-task` و `POST /complete`) تعمل تلقائياً بدون تدخلك بعد ضبط صلاحية الـ Custom Connector على **Allow** في Muse وتأكيد شكل الـ Payload مرة واحدة في Instinct. أي إجراء حساس خارجي (إرسال رسائل لأشخاص آخرين، دفع مالي، حذف) يظل محمياً بموافقتك اليدوية.
* **عدم الاعتماد على `/ping` كأمر:** رابط الـ Ping مجرد جرس تنبيه؛ الوكيل يتحقق دائماً من المهمة الحقيقية عبر الـ API المشفّر قبل التنفيذ.
* **معالجة التعطل وانتهاء الرصيد:** إذا توقف أحد المساعدين أو نفد رصيده، ينتهي الحجز (`lease_until`) تلقائياً ويظهر لك تنبيه في شاشة التطبيق لإعادة إسناد المهمة لحساب آخر بضغطة واحدة.

---

## 6. خارطة التنفيذ العملية (من التليفون فقط)

1. **تجهيز الحسابات المجانية:** حساب [GitHub](https://github.com/) + حساب [Cloudflare](https://dash.cloudflare.com/) (Workers + D1 + R2) + مفاتيح [Google AI Studio](https://aistudio.google.com/docs/pricing) + حساب إيميل مجاني (Resend/Brevo) لإيقاظ Instinct.
2. **بناء ونشر السيرفر والواجهة:** رفع ملفات المشروع (`worker.js`, `schema.sql`, `app.html`, `manifest.json`, `sw.js`) على GitHub وربطها بـ Cloudflare Workers.
3. **استخراج ملف الـ APK:** تحويل رابط التطبيق إلى `.apk` مجاناً عبر [PWABuilder](https://www.pwabuilder.com/) أو GitHub Actions وتثبيته على تليفونك.
4. **تعريف الحسابات مرة واحدة:** استخدام البرومبتات الجاهزة في ملف **`prompts.md`** لربط حسابات Muse و Instinct وتجربة أول جروب برمجة كامل.
