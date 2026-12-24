import type { Metadata, Viewport } from "next";
import { GeistSans } from "geist/font/sans";
import { GeistMono } from "geist/font/mono";
import "./globals.css";
import { Providers } from "@/components/providers";

export const metadata: Metadata = {
  title: { default: "Guard — Discord security by Quadton", template: "%s · Guard" },
  description:
    "Guard is Quadton's Discord security platform: anti-raid, anti-nuke, anti-spam, AutoMod, phishing protection, verification, moderation and incident response in one platform.",
  applicationName: "Guard",
  icons: { icon: "/icon.svg" },
};

export const viewport: Viewport = {
  themeColor: "#09090b",
  width: "device-width",
  initialScale: 1,
};

const bootScript = `(function(){try{var t=localStorage.getItem('guard_theme');if(t==='light')document.documentElement.classList.add('light');var a=localStorage.getItem('guard_accent');if(a)document.documentElement.dataset.accent=a;}catch(e){}})();`;

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="en" className={`${GeistSans.variable} ${GeistMono.variable}`} suppressHydrationWarning>
      <head>
        <script dangerouslySetInnerHTML={{ __html: bootScript }} />
      </head>
      <body className="min-h-screen bg-bg text-fg antialiased">
        <Providers>{children}</Providers>
      </body>
    </html>
  );
}
