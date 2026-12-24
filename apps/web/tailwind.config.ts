import type { Config } from "tailwindcss";

const withAlpha = (name: string) => `hsl(var(--${name}) / <alpha-value>)`;

const config: Config = {
  darkMode: ["class"],
  content: ["./src/**/*.{ts,tsx}"],
  theme: {
    extend: {
      colors: {
        bg: withAlpha("bg"),
        surface: withAlpha("surface"),
        "surface-2": withAlpha("surface-2"),
        "surface-3": withAlpha("surface-3"),
        line: withAlpha("line"),
        fg: withAlpha("fg"),
        muted: withAlpha("muted"),
        faint: withAlpha("faint"),
        accent: {
          DEFAULT: withAlpha("accent"),
          fg: withAlpha("accent-fg"),
          soft: withAlpha("accent-soft"),
        },
        ok: withAlpha("ok"),
        warn: withAlpha("warn"),
        danger: withAlpha("danger"),
        info: withAlpha("info"),
      },
      fontFamily: {
        sans: ["var(--font-sans)", "ui-sans-serif", "system-ui", "sans-serif"],
        mono: ["var(--font-mono)", "ui-monospace", "SFMono-Regular", "monospace"],
      },
      borderRadius: {
        lg: "0.625rem",
        xl: "0.875rem",
        "2xl": "1.125rem",
      },
      fontSize: {
        "2xs": ["0.6875rem", { lineHeight: "1rem", letterSpacing: "0.06em" }],
      },
      boxShadow: {
        panel: "0 1px 0 0 hsl(var(--fg) / 0.04) inset, 0 18px 40px -24px rgb(0 0 0 / 0.55)",
        pop: "0 24px 60px -20px rgb(0 0 0 / 0.55)",
      },
      keyframes: {
        "fade-in": { from: { opacity: "0", transform: "translateY(4px)" }, to: { opacity: "1", transform: "translateY(0)" } },
        "pulse-dot": { "0%, 100%": { opacity: "1" }, "50%": { opacity: "0.35" } },
        shimmer: { "100%": { transform: "translateX(100%)" } },
      },
      animation: {
        "fade-in": "fade-in 0.25s ease-out both",
        "pulse-dot": "pulse-dot 1.8s ease-in-out infinite",
        shimmer: "shimmer 1.6s infinite",
      },
    },
  },
  plugins: [],
};

export default config;
