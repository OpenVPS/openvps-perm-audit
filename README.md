# openvps-perm-audit

أداة بتلف على فولدرات السيرفر وبتطلّع الملفات اللي صلاحياتها خطرة: ملف أي حد يقدر يكتب فيه، فولدر مفتوح للكتابة من غير sticky bit، ملفات setuid وsetgid، وملفات أسرار أي حد تاني يقدر يقراها. بايثون 3 بدون مكتبات.

Walks your directories and reports risky permissions: files anyone can write, directories anyone can write to without the sticky bit, setuid and setgid files, and secret files other users can read. Pure Python 3, no dependencies.

## التثبيت / Install

```bash
git clone https://github.com/OpenVPS/openvps-perm-audit.git
cd openvps-perm-audit
```

## الاستخدام / Usage

```bash
# فحص سريع لمجلدات الإعدادات
python3 perm_audit.py /etc /srv

# اعتبر ملفات .env و*.key أسرار
python3 perm_audit.py /etc /srv --secrets '.env' --secrets '*.key'

# استثني اللي متعوّد عليه
python3 perm_audit.py /etc --allow 'ssl/private/*' --exclude '*.pid'

# JSON للماكينة
python3 perm_audit.py /etc --json
```

مثال مخرجات / Example output:

```text
HIGH   setuid                     -rwsr-xr-x  bin/tool
HIGH   world-writable-file        -rw-rw-rw-  etc/world.txt
HIGH   world-writable-dir         drwxrwxrwx  tmpdir
MEDIUM setgid                     -rwxr-sr-x  bin/gtool
MEDIUM sticky-world-writable-dir  drwxrwxrwt  sticky

summary: 3 high, 2 medium
FAILED: 3 high findings
```

## إيه اللي بيتفحص / What it checks

| الحالة / Finding | الخطورة / Severity | المعنى / Meaning |
| --- | --- | --- |
| `world-writable-file` | high | أي مستخدم يقدر يعدّل الملف |
| `world-writable-dir` | high | أي مستخدم يقدر يضيف أو يمسح جواه |
| `setuid` | high | الملف بيشتغل بصلاحيات صاحبه |
| `sticky-world-writable-dir` | medium | مفتوح للكتابة بس فيه sticky، زي `/tmp` |
| `setgid` | medium | الملف بيشتغل بصلاحيات الجروب |
| `readable-secret` | medium | ملف سرّي مقروء للجروب أو للكل |

## الخيارات / Options

- `--exclude GLOB`: يتخطى المسارات اللي تطابق الباترن، بيتكرر / skip matching paths.
- `--allow GLOB`: مسارات معروفة ومقبولة تتجاهلها، بيتكرر / known-good paths to ignore.
- `--secrets GLOB`: يعتبر الملفات اللي تطابق الباترن أسرار، بيتكرر / treat matching files as secrets.
- `--fail-on high|any|none`: إمتى يفشل الأمر (الافتراضي high) / what fails the run.
- `--json`: مخرجات JSON / JSON output.

## أكواد الخروج / Exit codes

- `0`: مفيش حاجة خطرة على المستوى اللي اخترته / nothing at the chosen level.
- `1`: فيه findings بالخطورة المطلوبة / findings at the chosen severity.
- `2`: مفيش أي حاجة اتفحصت، اتأكد من المسارات / nothing was scanned.

## كل يوم / Daily from cron

```cron
0 4 * * * cd /opt/openvps-perm-audit && python3 perm_audit.py /etc /srv /var/www --secrets '.env' --secrets '*.key' --json
```

## ملاحظات / Notes

الـ symlinks بتتخطى افتراضياً عشان ما تلفش على نفس المكان مرتين. الملفات اللي مش مقروءة أو مش ممكن تعملها stat بتتنبّه وتتخطى. الأداة بتحتاج صلاحية قراءة على المسارات اللي بتفحصها، مش root بالضرورة، بس بعض المجلدات هتتخطى لو مش قادر تقراها.

Symlinks are skipped by default so a link cannot make it walk the same tree twice. Files that cannot be read or stat-ed are reported and skipped. It needs read access to the paths you give it; root is not required, but directories you cannot read are skipped.

`--allow` بياخد باترن على المسار النسبي زي `ssl/private/*` أو على اسم الملف زي `*.pid`.

`--allow` matches either the relative path, such as `ssl/private/*`, or the file name, such as `*.pid`.

## الترخيص / License

MIT
