import Landing from "../landing/main";

const siteUrl = "https://www.grepurpl.com";

const faq = [
  {
    question: "Does grepurpl run my code?",
    answer: "No. Repository files, manifests and archives are treated as untrusted input and only read. Build scripts, package hooks and tests are never executed during static analysis.",
  },
  {
    question: "What exactly does it detect?",
    answer: "Code patterns in selected Python, JavaScript and TypeScript through local Semgrep rules, vulnerable dependencies through Trivy, and committed secrets through Gitleaks. Coverage is listed in each report.",
  },
  {
    question: "Does a finding mean my app is exploitable?",
    answer: "Not necessarily. A static finding is a signal with evidence attached: scanner, commit, file, line and fingerprint. Dynamic validation is still experimental and does not confirm customer findings.",
  },
  {
    question: "Can grepurpl fix my code?",
    answer: "Today it updates supported pinned Python dependencies, re-audits the result and can open a draft pull request for you to review. It is not a general code repair agent yet.",
  },
  {
    question: "How do you know a fix worked?",
    answer: "The same checks run on the code before and after. You get what was resolved, what remains and what was introduced. If rules, engines or coverage differ, no comparison is produced.",
  },
  {
    question: "What happens to secrets found in my repo?",
    answer: "Their values are redacted and discarded. They are not stored in the findings. You should still rotate any secret that reached your history.",
  },
  {
    question: "Does my code leave my machine?",
    answer: "With the command line or the local MCP server, local folders stay on your machine. With a hosted scan, the source has to be sent to the service to be analyzed.",
  },
  {
    question: "Does a clean report mean I am secure?",
    answer: "No. It means the completed checks reported nothing. Missing or stale vulnerability data counts as a failed check, never as a clean result.",
  },
  {
    question: "Which coding agents can use it?",
    answer: "Setup is documented for Claude Code, Cursor and Codex through the MCP server. Other clients that support local MCP servers should connect the same way.",
  },
];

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
    {
      "@type": "FAQPage",
      "@id": siteUrl + "/#faq",
      mainEntity: faq.map(({ question, answer }) => ({
        "@type": "Question",
        name: question,
        acceptedAnswer: {
          "@type": "Answer",
          text: answer,
        },
      })),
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
