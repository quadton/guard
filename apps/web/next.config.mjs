/** @type {import('next').NextConfig} */
const backend = (process.env.BACKEND_URL || "http://localhost:8080").replace(/\/$/, "");

const nextConfig = {
  reactStrictMode: true,
  poweredByHeader: false,
  async rewrites() {
    return [
      // Same-origin proxy to the Rust API so session cookies are first-party.
      { source: "/api/:path*", destination: `${backend}/api/:path*` },
    ];
  },
  async headers() {
    const security = [
      { key: "X-Content-Type-Options", value: "nosniff" },
      { key: "X-Frame-Options", value: "DENY" },
      { key: "Referrer-Policy", value: "strict-origin-when-cross-origin" },
      { key: "Permissions-Policy", value: "camera=(), microphone=(), geolocation=()" },
      {
        key: "Content-Security-Policy",
        value: [
          "default-src 'self'",
          "script-src 'self' 'unsafe-inline' 'unsafe-eval'",
          "style-src 'self' 'unsafe-inline'",
          "img-src 'self' data: blob: https://cdn.discordapp.com https://avatars.githubusercontent.com",
          "font-src 'self' data:",
          "connect-src 'self' ws: wss: https:",
          "frame-ancestors 'none'",
          "base-uri 'self'",
          "form-action 'self' https://discord.com",
        ].join("; "),
      },
    ];
    return [{ source: "/(.*)", headers: security }];
  },
};

export default nextConfig;
