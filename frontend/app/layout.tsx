import type { Metadata } from "next";
import "./globals.css";

const siteUrl = "https://www.grepurpl.com";
const siteName = "grepurpl";
const description =
  "Evidence-driven security audits for public GitHub repositories. Inspect findings, review scanner evidence, and compare remediation results. Open-source CLI and local MCP server.";

export const metadata: Metadata = {
  metadataBase: new URL(siteUrl),
  applicationName: siteName,
  title: {
    default: "grepurpl — Evidence-driven repository security",
    template: "%s | grepurpl",
  },
  description,
  alternates: {
    canonical: "/",
  },
  keywords: [
    "repository security scanner",
    "GitHub repository security audit",
    "static application security testing",
    "SAST",
    "dependency vulnerability scanning",
    "secret detection",
    "security findings",
    "remediation verification",
    "MCP security tools",
    "open source security CLI",
  ],
  category: "technology",
  creator: "grepurpl",
  publisher: "grepurpl",
  robots: {
    index: true,
    follow: true,
    googleBot: {
      index: true,
      follow: true,
      "max-video-preview": -1,
      "max-image-preview": "large",
      "max-snippet": -1,
    },
  },
  openGraph: {
    type: "website",
    url: siteUrl,
    siteName,
    title: "grepurpl — Security findings you can inspect. Fixes you can verify.",
    description,
    locale: "en_US",
    images: [{ url: "/opengraph-image", width: 1200, height: 630, alt: "grepurpl — Evidence-driven repository security" }],
  },
  twitter: {
    card: "summary_large_image",
    title: "grepurpl — Evidence-driven repository security",
    description,
    images: ["/twitter-image"],
  },
  icons: {
    icon: [{ url: "/landing/icon.png", type: "image/png" }],
    shortcut: "/landing/icon.png",
    apple: [{ url: "/landing/icon.png", type: "image/png" }],
  },
};

export default function RootLayout({ children }: Readonly<{ children: React.ReactNode }>) {
  return (
    <html lang="en">
      <body>{children}</body>
    </html>
  );
}
