import Landing from "../landing/main";

const siteUrl = "https://www.grepurpl.com";

const structuredData = {
  "@context": "https://schema.org",
  "@graph": [
    {
      "@type": "Organization",
      "@id": siteUrl + "/#organization",
      name: "grepurpl",
      url: siteUrl,
      logo: {
        "@type": "ImageObject",
        url: siteUrl + "/landing/icon.png",
      },
      sameAs: ["https://github.com/christopherdikesa/grepurpl"],
    },
    {
      "@type": "WebSite",
      "@id": siteUrl + "/#website",
      url: siteUrl,
      name: "grepurpl",
      publisher: { "@id": siteUrl + "/#organization" },
      inLanguage: "en",
    },
    {
      "@type": "SoftwareApplication",
      "@id": siteUrl + "/#software",
      name: "grepurpl",
      url: siteUrl,
      applicationCategory: "DeveloperApplication",
      operatingSystem: "Linux, macOS, Windows",
      description:
        "Evidence-driven security assessment for software repositories. Inspect repository snapshots, record scanner findings with evidence, apply supported dependency fixes, and compare results after re-scanning.",
      softwareVersion: "Preview",
      license: "https://www.apache.org/licenses/LICENSE-2.0",
      codeRepository: "https://github.com/christopherdikesa/grepurpl",
      isAccessibleForFree: true,
      publisher: { "@id": siteUrl + "/#organization" },
      featureList: [
        "Public GitHub repository security audits from the website",
        "Static code analysis with Semgrep",
        "Dependency vulnerability checks with Trivy",
        "Secret detection with Gitleaks",
        "Evidence and source revision tracking for findings",
        "Before-and-after remediation comparison",
        "Open-source command-line interface",
        "Local Model Context Protocol server",
      ],
    },
  ],
};

export default function Home() {
  return (
    <>
      <script
        type="application/ld+json"
        dangerouslySetInnerHTML={{ __html: JSON.stringify(structuredData).replace(/</g, "\\u003c") }}
      />
      <Landing />
    </>
  );
}
