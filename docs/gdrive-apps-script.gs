// ============================================================
// Muse Squad Hub — Google Drive Apps Script (مرجعي)
// ده الكود اللي بيتنشر كـ Web App على حساب Google بتاعك،
// وبيستقبل الملفات الأكبر من 1.5 ميجابايت من البرنامج
// وبيحفظها في فولدر MuseSquadHub_Uploads على Drive بتاعك.
//
// خطوات النشر بالعربي في ملف docs/GDRIVE-SETUP-AR.md
//
// ⚠️ مهم جدًا:
// 1) غيّر قيمة SECRET اللي تحت لسر طويل من عندك، وحط نفس
//    القيمة بالحرف في Cloudflare باسم GDRIVE_SCRIPT_SECRET.
//    السر ده هو الحماية الوحيدة للـ Web App، فما تشاركهوش.
// 2) كل ملف بيترفع بيبقى مشاركته "أي حد معاه الرابط يقدر
//    يشوفه" عشان الوكلاء يقدروا ينزلوه. ما ترفعش ملفات
//    حساسة بالطريقة دي.
// ============================================================

const SECRET = "CHANGE_ME_TO_A_LONG_RANDOM_SECRET";
const FOLDER_NAME = "MuseSquadHub_Uploads";

function jsonOut(obj) {
  return ContentService.createTextOutput(JSON.stringify(obj))
    .setMimeType(ContentService.MimeType.JSON);
}

function doPost(e) {
  try {
    const data = JSON.parse(e.postData.contents);
    if (!data || data.secret !== SECRET) {
      return jsonOut({ error: "unauthorized" });
    }
    if (!data.base64 || !data.fileName) {
      return jsonOut({ error: "missing fileName/base64" });
    }
    const folders = DriveApp.getFoldersByName(FOLDER_NAME);
    const folder = folders.hasNext() ? folders.next() : DriveApp.createFolder(FOLDER_NAME);
    const blob = Utilities.newBlob(
      Utilities.base64Decode(data.base64),
      data.contentType || "application/octet-stream",
      data.fileName
    );
    const file = folder.createFile(blob);
    file.setSharing(DriveApp.Access.ANYONE_WITH_LINK, DriveApp.Permission.VIEW);
    const id = file.getId();
    return jsonOut({
      ok: true,
      id: id,
      viewUrl: file.getUrl(),
      downloadUrl: "https://drive.google.com/uc?export=download&id=" + id
    });
  } catch (err) {
    return jsonOut({ error: String(err) });
  }
}
