import type { Metadata, Viewport } from "next";
import { cookies } from "next/headers";
import type { ReactNode } from "react";
import { ToastProvider } from "@/components/ui";
import { I18nProvider, type Lang, type Theme } from "@/lib/i18n";
import "./globals.css";

export const metadata: Metadata = {
  title: { default: "ARGUS DFIR", template: "%s · ARGUS DFIR" },
  description: "ARGUS — evidence-first digital forensics and incident response platform",
  robots: { index: false, follow: false },
};

export const viewport: Viewport = { width: "device-width", initialScale: 1, themeColor: "#0a101c" };

export default async function RootLayout({ children }: { children: ReactNode }) {
  const jar = await cookies();
  const lang: Lang = jar.get("argus_lang")?.value === "ar" ? "ar" : "en";
  const theme: Theme = jar.get("argus_theme")?.value === "light" ? "light" : "dark";
  return (
    <html lang={lang} dir={lang === "ar" ? "rtl" : "ltr"} data-theme={theme}>
      <body>
        <I18nProvider lang={lang} theme={theme}>
          <ToastProvider>{children}</ToastProvider>
        </I18nProvider>
      </body>
    </html>
  );
}
