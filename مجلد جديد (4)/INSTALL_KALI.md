# 🐧 تثبيت CyberMind X على Kali Linux

## الطريقة 1: عبر GitHub (مستحسن)

### 1. إنشاء مستودع GitHub
أولاً، ارفع المشروع إلى GitHub من جهاز Windows الحالي:

```bash
# على Windows - في مجلد المشروع
cd "c:/Users/HP/Desktop/مجلد جديد (4)"
git init
git add .
git commit -m "CyberMind X - Initial commit"
```

ثم أنشئ مستودعاً على [GitHub](https://github.com/new) باسم `cybermind-x` وارفع الكود:

```bash
git remote add origin https://github.com/<your-username>/cybermind-x.git
git branch -M main
git push -u origin main
```

### 2. التنزيل على Kali Linux

```bash
# على Kali Linux
cd ~
git clone https://github.com/<your-username>/cybermind-x.git
cd cybermind-x
```

---

## الطريقة 2: عبر USB / SCP (بدون GitHub)

### على Windows (جهاز المصدر):
```powershell
# ضغط المجلد
Compress-Archive -Path "c:/Users/HP/Desktop/مجلد جديد (4)" -DestinationPath "C:\cybermind-x.zip"
```

### على Kali Linux:
```bash
# بعد نسخ الملف عبر USB أو SCP
unzip cybermind-x.zip -d ~/cybermind-x
cd ~/cybermind-x
```

---

## 📦 المتطلبات (Kali Linux)

### 1. التحقق من Python
```bash
python3 --version   # يجب أن يكون ≥ 3.10
```

### 2. تثبيت الاعتماديات (اختياري - للتشفير فقط)
```bash
# المكتبة الوحيدة المطلوبة خارجياً (لتشفير بيانات الاعتماد)
pip3 install cryptography

# جميع الملفات الأخرى تعتمد فقط على المكتبات المدمجة في Python:
# - sqlite3 (مدمج)
# - http.client (مدمج)
# - json, re, hashlib, ssl ... إلخ (كلها مدمجة)
```

### 3. تجربة التشغيل
```bash
# إنشاء ملف إعدادات نموذجي
python3 orchestrator.py --init

# عرض المساعدة
python3 orchestrator.py --help
```

---

## 🚀 التشغيل السريع

### 1. إعداد ملف الإعدادات
```bash
# عدّل الملف الناتج config.example.json ببياناتك الفعلية
nano config.example.json
```

### 2. تشغيل دورة الفحص الكاملة
```bash
python3 orchestrator.py --config config.example.json
```

### 3. تشغيل مرحلة محددة
```bash
# استطلاع فقط
python3 recon_agent.py --domain example.com

# زحف مصادق عليه
python3 auth_crawler.py --host app.example.com --scheme https

# بناء قاعدة المعرفة (بعد الاستطلاع والزحف)
python3 knowledge_graph.py --db output/knowledge_graph.db --recon output/recon_results.json --crawl output/crawl_results.json --crawl-host app.example.com

# فحص الأسرار
python3 secrets_detector.py --mode live --db output/knowledge_graph.db --host app.example.com

# فحص IDOR
python3 idor_agent.py --db output/knowledge_graph.db --host app.example.com
```

### 4. توليد تقرير احترافي
```bash
python3 report_generator.py --db output/knowledge_graph.db --output report.md --client "اسم العميل" --engagement-id "ENG-2024-001"
```

---

## ⚠️ ملاحظات مهمة لـ Kali Linux

1. **الصلاحيات**: لا تشغّل الأداة بصلاحيات root (`sudo`) إلا إذا كان ذلك ضرورياً للغاية
2. **المفتاح السري**: تأكد من إضافة `vault.key` إلى `.gitignore` قبل رفع الكود
3. **الشبكة**: الأداة تحتاج اتصال إنترنت للهدف، تأكد من اتصال Kali بالشبكة
4. **الترخيص**: لا تستخدم الأداة إلا على أهداف تملك تفويضاً كتابياً صريحاً لاختبارها

---

## 🔧 استكشاف الأخطاء

### `ModuleNotFoundError: No module named 'cryptography'`
```bash
pip3 install cryptography
```

### `Permission denied` عند تنفيذ الملفات
```bash
chmod +x *.py
```

### SSL certificate errors
هذا متوقع - الأداة تتعمد تجاهل التحقق من الشهادة (لأغراض اختبار الاختراق فقط)
