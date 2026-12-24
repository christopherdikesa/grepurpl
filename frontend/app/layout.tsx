import type { Metadata } from "next";
import "./globals.css";

export const metadata: Metadata = {
  title: "grepurpl — Know what is vulnerable. Prove what is fixed.",
  description: "Evidence-led application security. Find vulnerabilities, review fixes, and verify remediation.",
};

export default function RootLayout({ children }: Readonly<{ children: React.ReactNode }>) {
  return (<html lang="en"><body>{children}</body></html>);
}
