# تجهيز Cloudflare — الخطوات اللي على أحمد بس

الكود جاهز، والنشر محتاج حساب Cloudflare بتاعك. ما تبعتش أي توكن في الشات.

1. ادخل dash.cloudflare.com واعمل حساب/سجل دخول.
2. Workers & Pages ← D1 ← Create database باسم `muse-squad-db`، وانسخ الـ database_id.
3. افتح قاعدة البيانات ← Console والصق محتوى `schema.sql` ونفذه.
4. R2 ← Create bucket باسم `muse-squad-media` (ممكن يطلب تفعيل R2 ببطاقة للتحقق حتى في المجاني؛ لو طلب وانت مش عايز، وقف وقولنا).
5. Workers & Pages ← Create ← Import a repository واختار ريبو `muse-squad-hub` العام، وDeploy.
6. قبل النشر أو بعده: حط الـ database_id مكان `REPLACE_WITH_YOUR_D1_DATABASE_ID` في `wrangler.toml` (أو ابعته لينا، هو معرف مش سر) واعمل Redeploy.
7. من إعدادات الـ Worker ← Variables & Secrets ضيف `APP_ADMIN_PIN` برقم سري من عندك (مهم: من غيره لوحة التحكم مفتوحة لأي حد معاه اللينك)، واختياريًا `RESEND_API_KEY`.
8. ابعت لنا لينك `*.workers.dev` اللي يطلع، وساعتها نشغل بناء الـ APK من GitHub Actions باللينك ده وننشره في Release.
