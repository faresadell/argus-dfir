"use client";

import { createContext, useCallback, useContext, useMemo, useState, type ReactNode } from "react";

export type Lang = "en" | "ar";
export type Theme = "dark" | "light";

const en = {
  "app.tagline": "Digital Forensics & Incident Response",
  "nav.overview": "Overview",
  "nav.dashboard": "Dashboard",
  "nav.cases": "Cases",
  "nav.investigation": "Investigation",
  "nav.platform": "Platform",
  "nav.tools": "Tools & capabilities",
  "nav.system": "System health",
  "nav.administration": "Administration",
  "nav.users": "Users",
  "nav.audit": "Audit log",
  "nav.license": "Licence",
  "nav.retention": "Retention & hold",
  "nav.incidents": "Incidents",
  "nav.hunts": "Threat hunting",
  "nav.endpoints": "Endpoints",
  "nav.account": "My account",
  "action.signout": "Sign out",
  "action.signin": "Sign in",
  "action.create": "Create",
  "action.cancel": "Cancel",
  "action.save": "Save",
  "action.retry": "Retry",
  "action.upload": "Upload",
  "action.download": "Download",
  "action.verify": "Verify integrity",
  "action.newCase": "New case",
  "action.newInvestigation": "New investigation",
  "action.refresh": "Refresh",
  "theme.dark": "Dark",
  "theme.light": "Light",
  "login.title": "Sign in to ARGUS",
  "login.sub": "Use the account issued by your ARGUS administrator.",
  "login.username": "Username",
  "login.password": "Password",
  "login.failed": "Sign-in failed. Check your username and password.",
  "login.rate": "Too many attempts. Wait a moment and try again.",
  "login.otp": "Authenticator code",
  "login.otp.help": "Enter the 6-digit code from your authenticator app, or one of your recovery codes.",
  "login.otp.failed": "Sign-in failed. Check the code and try again (each code works once).",
  "login.sso": "Sign in with",
  "login.or": "or",
  "login.sso.failed": "Single sign-on failed.",
  "login.pitch.title": "Evidence-first investigations.",
  "login.pitch.body": "Integrity-verified intake, deterministic specialist analysis, and findings that always cite the evidence they rest on.",
  "login.pitch.1": "SHA-256 verified evidence with hash-chained custody",
  "login.pitch.2": "Specialists for disk, Windows, Linux, network, memory, malware and documents",
  "login.pitch.3": "Explainable correlations — facts separated from hypotheses",
  "login.pitch.4": "Reproducible JSON, HTML and PDF reports",
  "common.loading": "Loading…",
  "common.none": "None",
  "common.unavailable": "Unavailable",
  "common.status": "Status",
  "common.created": "Created",
  "common.updated": "Updated",
  "common.name": "Name",
  "common.description": "Description",
  "common.actions": "Actions",
  "common.all": "All",
  "common.search": "Search",
  "error.title": "Something went wrong",
  "error.denied": "You do not have access to this resource.",
  "error.notFound": "Not found, or you are not a member of this case.",
  "error.unreachable": "The ARGUS API is not reachable.",
  "status.open": "Open",
  "status.in_progress": "In progress",
  "status.on_hold": "On hold",
  "status.closed": "Closed",
  "case.tabs.overview": "Overview",
  "case.tabs.evidence": "Evidence",
  "case.tabs.investigations": "Investigations",
  "case.tabs.findings": "Findings",
  "case.tabs.timeline": "Timeline",
  "case.tabs.correlation": "Correlation",
  "case.tabs.reports": "Reports",
  "case.tabs.activity": "Activity",
} as const;

type Key = keyof typeof en;

const ar: Partial<Record<Key, string>> = {
  "app.tagline": "التحقيق الجنائي الرقمي والاستجابة للحوادث",
  "nav.overview": "نظرة عامة",
  "nav.dashboard": "لوحة المتابعة",
  "nav.cases": "القضايا",
  "nav.investigation": "التحقيق",
  "nav.platform": "المنصة",
  "nav.tools": "الأدوات والقدرات",
  "nav.system": "حالة النظام",
  "nav.administration": "الإدارة",
  "nav.users": "المستخدمون",
  "nav.audit": "سجل التدقيق",
  "nav.license": "الترخيص",
  "nav.retention": "الاحتفاظ والحجز القانوني",
  "nav.incidents": "الحوادث",
  "nav.hunts": "صيد التهديدات",
  "nav.endpoints": "الأجهزة الطرفية",
  "nav.account": "حسابي",
  "action.signout": "تسجيل الخروج",
  "action.signin": "تسجيل الدخول",
  "action.create": "إنشاء",
  "action.cancel": "إلغاء",
  "action.save": "حفظ",
  "action.retry": "إعادة المحاولة",
  "action.upload": "رفع",
  "action.download": "تنزيل",
  "action.verify": "التحقق من السلامة",
  "action.newCase": "قضية جديدة",
  "action.newInvestigation": "تحقيق جديد",
  "action.refresh": "تحديث",
  "theme.dark": "داكن",
  "theme.light": "فاتح",
  "login.title": "تسجيل الدخول إلى ARGUS",
  "login.sub": "استخدم الحساب الذي أصدره مسؤول ARGUS.",
  "login.username": "اسم المستخدم",
  "login.password": "كلمة المرور",
  "login.failed": "فشل تسجيل الدخول. تحقق من اسم المستخدم وكلمة المرور.",
  "login.rate": "محاولات كثيرة. انتظر قليلاً ثم حاول مجدداً.",
  "login.otp": "رمز تطبيق المصادقة",
  "login.otp.help": "أدخل الرمز المكوّن من 6 أرقام من تطبيق المصادقة، أو أحد رموز الاسترداد.",
  "login.otp.failed": "فشل تسجيل الدخول. تحقق من الرمز وحاول مجدداً (كل رمز يُستخدم مرة واحدة).",
  "login.sso": "تسجيل الدخول عبر",
  "login.or": "أو",
  "login.sso.failed": "فشل تسجيل الدخول الموحّد.",
  "login.pitch.title": "تحقيقات تبدأ من الدليل.",
  "login.pitch.body": "استلام أدلة مُتحقَّق من سلامتها، وتحليل متخصص حتمي، ونتائج تستند دائماً إلى الدليل الذي تقوم عليه.",
  "login.pitch.1": "أدلة مُتحقَّق منها بـ SHA-256 مع سلسلة حيازة مُجزّأة",
  "login.pitch.2": "محللون متخصصون للأقراص وويندوز ولينكس والشبكات والذاكرة والبرمجيات الخبيثة والمستندات",
  "login.pitch.3": "ارتباطات قابلة للتفسير — الحقائق منفصلة عن الفرضيات",
  "login.pitch.4": "تقارير JSON وHTML وPDF قابلة لإعادة الإنتاج",
  "common.loading": "جارٍ التحميل…",
  "common.none": "لا يوجد",
  "common.unavailable": "غير متاح",
  "common.status": "الحالة",
  "common.created": "تاريخ الإنشاء",
  "common.updated": "آخر تحديث",
  "common.name": "الاسم",
  "common.description": "الوصف",
  "common.actions": "إجراءات",
  "common.all": "الكل",
  "common.search": "بحث",
  "error.title": "حدث خطأ",
  "error.denied": "ليست لديك صلاحية الوصول إلى هذا المورد.",
  "error.notFound": "غير موجود، أو أنك لست عضواً في هذه القضية.",
  "error.unreachable": "تعذّر الوصول إلى واجهة ARGUS.",
  "status.open": "مفتوحة",
  "status.in_progress": "قيد العمل",
  "status.on_hold": "معلّقة",
  "status.closed": "مغلقة",
  "case.tabs.overview": "نظرة عامة",
  "case.tabs.evidence": "الأدلة",
  "case.tabs.investigations": "التحقيقات",
  "case.tabs.findings": "النتائج",
  "case.tabs.timeline": "الخط الزمني",
  "case.tabs.correlation": "الارتباطات",
  "case.tabs.reports": "التقارير",
  "case.tabs.activity": "النشاط",
};

interface Ctx {
  lang: Lang;
  theme: Theme;
  t: (k: Key) => string;
  setLang: (l: Lang) => void;
  setTheme: (t: Theme) => void;
}

const I18nCtx = createContext<Ctx | null>(null);

function setPref(name: string, value: string) {
  // Display preferences only (not sensitive): readable by the server to render the right <html lang/dir/data-theme>.
  document.cookie = `${name}=${value}; path=/; max-age=31536000; samesite=strict`;
}

export function I18nProvider({ lang, theme: initialTheme, children }: { lang: Lang; theme: Theme; children: ReactNode }) {
  const [theme, setThemeState] = useState<Theme>(initialTheme);
  const t = useCallback((k: Key) => (lang === "ar" ? ar[k] : undefined) ?? en[k] ?? k, [lang]);
  const value = useMemo<Ctx>(
    () => ({
      lang,
      theme,
      t,
      setLang: (l) => {
        setPref("argus_lang", l);
        document.documentElement.lang = l;
        document.documentElement.dir = l === "ar" ? "rtl" : "ltr";
        window.location.reload();
      },
      setTheme: (th) => {
        setPref("argus_theme", th);
        document.documentElement.dataset.theme = th;
        setThemeState(th);
      },
    }),
    [lang, theme, t],
  );
  return <I18nCtx.Provider value={value}>{children}</I18nCtx.Provider>;
}

export function useI18n(): Ctx {
  const c = useContext(I18nCtx);
  if (!c) throw new Error("useI18n outside I18nProvider");
  return c;
}
