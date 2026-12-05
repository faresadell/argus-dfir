# ARGUS product roadmap (commercial)

This is a plan, not a status report. Nothing here exists until [STATUS.md](STATUS.md) lists the test that proves it. The order puts
what customers pay for first, and keeps the forensic rules intact: evidence-first, no fabricated results, no LLM deciding findings,
and no capability claimed beyond the Capability Registry.

## ملخص تنفيذي (بالعربي)

- **المتاح الآن (تم اختباره):** منصة ARGUS على خادم الشركة: واجهة ويب احترافية (عربي/إنجليزي، داكن/فاتح)، رفع الأدلة مع SHA-256 وسلسلة الحيازة،
  تحقيق آلي بواسطة وكلاء متخصصين (سجلات لينكس، PCAP، آثار ويندوز، مستندات، ملفات تنفيذية)، نتائج مع مراجعة المحلل، خط زمني، ربط بين الأدلة،
  وتقارير JSON/HTML/PDF، ونشر بـ Docker. الأدوات غير المثبتة تظهر "غير متاحة" ولا تُزيَّف أبدًا.
- **المرحلة التالية (للبيع للشركات):** ترخيص واشتراكات (مفتاح ترخيص موقّع يعمل بدون إنترنت)، تعدد المؤسسات، تسجيل الدخول الموحد (SSO)، تقارير بهوية العميل.
- **محطة العمل (ويندوز/لينكس/ماك):** نسخة مكتبية تعمل بدون إنترنت، تضم المنصة نفسها وأدوات مفتوحة المصدر مشهورة (The Sleuth Kit، Wireshark/tshark، YARA،
  Volatility، ExifTool...) كبرامج منفصلة مع الالتزام الكامل بتراخيصها، وموقع تحميل بملفات موقّعة.
- **وضع الوكيل:** ترفع الملف فيُحلَّل تلقائيًا ويخرج تقرير، أو تعمل يدويًا خطوة بخطوة. هذا موجود جزئيًا الآن عبر "Run investigation"، والمطلوب
  وضع "ملف واحد ← تقرير" بضغطة واحدة ومسار يدوي موجَّه.
- **تنبيه قانوني:** دمج أدوات بترخيص GPL (مثل Wireshark) في منتج تجاري جائز كبرامج مستقلة مع إتاحة المصدر، لكن يجب مراجعة محامٍ قبل أول إصدار تجاري.

## 1. Sell to companies: licensing and subscriptions

| Item | Design notes | Done when |
|---|---|---|
| Offline licence file | Ed25519-signed JSON (`customer`, `edition`, `seats`, `features`, `not_after`), verified by the API at start and daily. No phone-home is needed, which suits air-gapped labs. An expired licence becomes **read-only**: evidence, custody and reports stay accessible, and nothing is ever deleted. | API tests for valid / expired / tampered / wrong-key licences; the console shows the licence state. |
| Editions | *Team* (single lab), *Enterprise* (SSO, multiple labs, priority support), *Workstation* (single examiner, offline). Features are gated in the API, never only in the UI. | Gate matrix tested like `test_authorization.py`. |
| Seats | Count enabled examiner accounts against the licence; administrators are free. Refuse creating account N+1, never disable existing accounts. | Tests. |
| Billing | Stripe or Paddle for subscriptions, kept outside the product. A webhook issues and renews licence files on the vendor side, so customer instances need no billing code. | Vendor service, separate repository. |

## 2. Enterprise readiness

- SSO: OIDC (Entra ID, Okta, Keycloak), mapping group claims to `examiner` / `admin`. Keep local accounts for break-glass.
- Multi-lab tenancy inside one deployment: `org_id` on cases, enforced in every repository query and covered by the isolation test suite.
- Report branding (logo, header, footer) from the customer, stored as data and rendered by the existing deterministic report builder.
- Hash-locked dependencies, signed images (cosign), SBOM (CycloneDX) per release, and the existing release gate and attestation extended to images.
- Complete the Arabic translation of all page text (today: navigation, shell and common labels).

## 3. Workstation edition (Windows, Linux, macOS)

Goal: one installer per OS that runs ARGUS locally, offline, for a single examiner.

- Packaging: the API, runner and console on loopback, inside a desktop shell (Tauri preferred: small, signed updates), with SQLite as the
  development-grade store. This needs a decision record, because SQLite is currently refused in production mode. A
  "workstation" profile would have its own documented guarantees.
- Analyzer isolation per OS: Linux keeps runc. Windows (Windows Sandbox / AppContainer) and macOS (App Sandbox / `sandbox-exec`) each need an
  isolation backend that passes the existing isolation test suite before any tool is enabled there. Until then, sandboxed tools are
  reported as unavailable on that OS.
- Code signing: an Authenticode certificate (Windows), Apple Developer ID plus notarisation (macOS), and GPG-signed packages (Linux).

## 4. Bundled open-source tool suite

Tools are shipped as **separate programs** that ARGUS invokes. They are never linked into ARGUS. Each one needs an adapter, ground-truth
fixtures and a Capability Registry entry before it is enabled. The table records their licences as published by each project; every
entry must be verified the same way [LICENSE_MATRIX.md](LICENSE_MATRIX.md) does before bundling.

| Tool | Purpose | Licence (to verify) | Bundling notes |
|---|---|---|---|
| The Sleuth Kit | file systems, partitions, deleted files | CPL / IPL / others | already integrated (`fls`, `mmls`); ship the source offer |
| Autopsy | GUI case browser on top of TSK | Apache-2.0 | optional companion app; import/export of ARGUS cases is a separate feature |
| Wireshark / tshark | protocol dissection | GPL-2.0 | separate executable plus source offer; the tshark adapter exists and reports unavailable when tshark is absent |
| YARA | rule matching | BSD-3-Clause | adapter exists; ship vetted rule sets only |
| capa, FLOSS (Mandiant FLARE) | capabilities (ATT&CK/MBC), obfuscated strings | Apache-2.0 (verified) | **integrated** (Phase 25), in the Docker image; see [TOOL_ECOSYSTEM.md](TOOL_ECOSYSTEM.md) |
| Volatility 3 | memory analysis | Volatility Software License | review whether its licence allows commercial redistribution, otherwise make it an operator-installed tool |
| ExifTool | metadata | Artistic / GPL | already integrated |
| qpdf | PDF structure | Apache-2.0 | already integrated |
| plaso (log2timeline) | super-timeline | Apache-2.0 (libyal: LGPL-3.0) | next candidate (optional specialist service) |
| Timesketch | collaborative timeline analysis | Apache-2.0 | interoperability: ARGUS exports Timesketch JSONL (Phase 25) |
| bulk_extractor | carving / feature extraction | MIT-style / public domain parts | candidate |

A lawyer must review the distribution obligations (source offers, notices) before the first commercial release.

## 5. Agent mode ("give it a file, get a report")

Today: select evidence, then **Run investigation**. The engine classifies the evidence by content, plans the specialists, runs them,
correlates and builds the report. Planned:

1. One-step intake: upload, then auto-investigate, then report (with an opt-in per case, because some labs require a human to start each analysis).
2. A guided manual mode: the examiner picks specialists and tools task by task. Each step goes through the same policy, the same
   recording and the same report.
3. An optional AI assistant that **explains** recorded findings in plain language. It is clearly labelled, never creates or changes findings,
   and is off by default (rule 4 of the README).

## 6. Download website

A static site (product pages, documentation, editions, pricing, a download page with SHA-256 checksums and signatures per installer, and
a changelog generated from releases). Downloads are served from release storage behind a CDN. Trial licences are issued by the vendor
service from §1.

## Suggested order

1. Licence file plus editions (§1), because it unblocks selling.
2. Full Arabic UI, report branding, and SSO (§2).
3. Linux workstation installer with the existing tools (§3, §4: the shortest path, because isolation is already proven on Linux).
4. Download site (§6) and agent mode one-step intake (§5).
5. Windows and macOS isolation backends, then those installers.
