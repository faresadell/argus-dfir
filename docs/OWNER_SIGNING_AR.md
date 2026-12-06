# خطوات التوقيع النهائية (يقوم بها المالك على جهازه)

هذه الخطوات **لا يمكن لأحد غيرك أن يقوم بها**. المفاتيح الخاصة تُنشأ على جهازك أنت، ولا تمر أبداً عبر محادثة أو GitHub أو هذا المستودع.

هناك مفتاحان منفصلان:

| المفتاح | وظيفته | أين يبقى |
|---|---|---|
| مفتاح الإصدار (release key) | يوقّع على كل إصدار حتى يقبله "حارس الإصدار" | مجلد خارج المستودع، ويُفضّل جهاز غير متصل بالإنترنت |
| مفتاح التراخيص (vendor key) | يوقّع على تراخيص العملاء وخدمة الفوترة | مجلد آخر خارج المستودع، مشفّر بكلمة مرور |

## ما تحتاجه على جهازك

- نسخة كاملة من المستودع: `git clone` عادي، وليس نسخة مختصرة (shallow).
- `python3` و`git` و`docker` و`openssl` الإصدار 3.
- لخطوة التوقيع على الإصدار: الجهاز الذي بُنيت عليه صورة البيئة المقفلة. على أي جهاز آخر يرفض أمر `build` العمل، وهذا مقصود (التفاصيل في `docs/RELEASE_ENVIRONMENT.md`، قسم "Limits").

## أولاً: مفتاح الإصدار

افتح الطرفية داخل مجلد المستودع، ثم نفّذ الأوامر بالترتيب:

```
umask 077
mkdir -p ~/argus-release-keys
python3 -I scripts/release_gate.py keygen --private ~/argus-release-keys/release.key --public ~/argus-release-keys/release.pub
```

1. سيطبع الأمر الأخير **بصمة** تبدأ بـ `sha256:`. اكتبها في مكان آمن خارج المستودع، مثلاً على ورقة أو في مدير كلمات المرور. هذه البصمة هي مرجع الثقة.
2. سجّل مفتاحك كمفتاح موثوق، وألغِ المفتاح القديم الذي أُنشئ في بيئة الاختبار:

```
python3 -I scripts/release_gate.py trust-update --public ~/argus-release-keys/release.pub --id owner-1 \
    --revoked-fingerprint sha256:6c4a6c9b67364b508e847a14f76538217dc8f0c162fff9156effc0bb018361d7
git commit -am "trust the owner release key, revoke the sandbox key"
```

3. افحص الثغرات قبل التوقيع. ابنِ الصور واعمل الـ SBOM، ثم حمّل بيانات الثغرات العامة وافحص:

```
scripts/sbom.sh
scripts/vuln_gate.py fetch --sbom dist/sbom/argus-<الإصدار>.cdx.json --out dist/osv
scripts/vuln_gate.py check --sbom dist/sbom/argus-<الإصدار>.cdx.json --osv dist/osv --waivers release/vuln_waivers.json --report dist/vuln/report.json
```

يجب أن تنتهي النتيجة بعبارة `VULN GATE PASSED`. إن فشل الفحص، حدّث الحزم المصابة. إن قررت قبول ثغرة معيّنة، اكتبها في `release/vuln_waivers.json` مع السبب وتاريخ الانتهاء واسم من وافق. لا تتجاوز الفحص.

4. وقّع على الإصدار. التوقيع يتم داخل الحاوية، والمفتاح يُقرأ فقط ولا يُطبع:

```
scripts/repro_env.sh attest --key ~/argus-release-keys/release.key --identity owner-1
git add release/attestation && git commit -m "release attestation"
```

5. تحقّق. ضع بصمتك مكان `<بصمتك>`:

```
scripts/repro_env.sh gate -- --trusted-fingerprint sha256:<بصمتك>
```

يجب أن تنتهي النتيجة بعبارة `RELEASE GATE PASSED`. إن لم تظهر، لا تنشر الإصدار، وأرسل لي نص الخطأ فقط، **بدون المفتاح**.

مهم: أي تعديل بعد التوقيع، حتى لو كان في التوثيق فقط، يحتاج توقيعاً جديداً.

## ثانياً: مفتاح التراخيص

```
mkdir -p ~/argus-vendor
scripts/license_issue.py keygen --key-id vendor-2027 --out ~/argus-vendor/license-signing.pem
```

- سيطلب منك الأمر كلمة مرور. اختر كلمة قوية واحفظها في مدير كلمات المرور.
- سيطبع **سطر المفتاح العام**. انسخ هذا السطر وحده إلى الملف `packages/core/argus_core/license_keys.txt`، ثم اعمل commit. المفتاح العام ليس سراً.
- ملف `license-signing.pem` هو المفتاح الخاص: لا تضعه في المستودع أبداً. الأداة نفسها ترفض حفظه داخل مستودع git.

لإصدار ترخيص لعميل:

```
scripts/license_issue.py issue --key ~/argus-vendor/license-signing.pem --key-id vendor-2027 \
    --license-id L-0001 --customer "اسم الشركة" --plan team --days 365 > customer.lic
```

خدمة الفوترة (Paddle) تستخدم المفتاح نفسه على خادمك. طريقة ربطه موجودة في `docs/BILLING.md`.

## النسخ الاحتياطي والطوارئ

- خذ نسخة احتياطية من المفتاحين على وسيط غير متصل، مثل ذاكرة USB مشفّرة تحفظها في مكان آمن.
- **إذا ضاع مفتاح الإصدار**: أنشئ زوجاً جديداً، ثم كرّر الخطوات من البداية، وضع البصمة القديمة في `--revoked-fingerprint`.
- **إذا سُرق مفتاح الإصدار**: افعل الشيء نفسه، واعتبر كل إصدار وُقّع به غير موثوق.
- **إذا سُرق مفتاح التراخيص**: أنشئ مفتاحاً جديداً بـ `key-id` جديد، وضع سطره العام بدل القديم في `license_keys.txt`، ثم أصدر للعملاء تراخيص جديدة.

## ما يبقى عليك بعد التوقيع (قرارات وأعمال خارج الكود)

- إنشاء حساب Paddle وربط الأسعار (`docs/BILLING.md`).
- حجز النطاق والاستضافة، وتعبئة `site/site.json`.
- المراجعة القانونية لصفحات الموقع ولتراخيص الأدوات: Volatility وTShark تحتاجان مراجعة قانونية.
- نسخ Windows وmacOS: تحتاج شهادات توقيع الكود باسم شركتك، وأجهزة بهذين النظامين للبناء والاختبار.
