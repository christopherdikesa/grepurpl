import { ImageResponse } from "next/og";

export const alt = "grepurpl — Security findings you can inspect. Fixes you can verify.";
export const size = { width: 1200, height: 630 };
export const contentType = "image/png";

export default function OpenGraphImage() {
  return new ImageResponse(
    (
      <div
        style={{
          width: "100%",
          height: "100%",
          display: "flex",
          flexDirection: "column",
          justifyContent: "center",
          padding: "88px",
          color: "#f8f2ff",
          background: "linear-gradient(135deg, #09060d 0%, #21102c 58%, #672d7a 100%)",
          fontFamily: "Arial, sans-serif",
        }}
      >
        <div style={{ color: "#d9a9ee", fontSize: 28, fontWeight: 700, marginBottom: 34 }}>
          GREPURPL · REPOSITORY SECURITY
        </div>
        <div style={{ fontSize: 68, lineHeight: 1.08, fontWeight: 800, maxWidth: 980 }}>
          Security findings you can inspect.
        </div>
        <div style={{ fontSize: 42, lineHeight: 1.2, color: "#d9a9ee", marginTop: 18 }}>
          Fixes you can verify.
        </div>
        <div style={{ fontSize: 24, color: "#c9bdcf", marginTop: 42 }}>
          Evidence-driven security assessment for software repositories
        </div>
        <div style={{ fontSize: 20, color: "#a995b5", marginTop: 20 }}>
          www.grepurpl.com
        </div>
      </div>
    ),
    { ...size },
  );
}
