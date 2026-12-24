/** Serves the original grepurpl site (generated into public/grepurpl) at its natural URLs. */
const site = ["style.css", "main.js", "fx.js", "config.js", "wire.js"].map((f) => ({
  source: `/${f}`,
  destination: `/grepurpl/${f}`,
}));

/** @type {import('next').NextConfig} */
const nextConfig = {
  async rewrites() {
    return {
      beforeFiles: [
        { source: "/", destination: "/grepurpl/index.html" },
        { source: "/index.html", destination: "/grepurpl/index.html" },
        { source: "/login", destination: "/grepurpl/login.html" },
        { source: "/login.html", destination: "/grepurpl/login.html" },
        ...site,
        { source: "/assets/:path*", destination: "/grepurpl/assets/:path*" },
      ],
    };
  },
};

export default nextConfig;
