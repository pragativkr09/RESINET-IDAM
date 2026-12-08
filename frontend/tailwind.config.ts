import type { Config } from "tailwindcss";

const config: Config = {
  content: [
    "./src/pages/**/*.{js,ts,jsx,tsx,mdx}",
    "./src/components/**/*.{js,ts,jsx,tsx,mdx}",
    "./src/app/**/*.{js,ts,jsx,tsx,mdx}",
  ],
  theme: {
    extend: {
      colors: {
        forest: {
          bg: "#14231D",
          sidebar: "#1A2C24",
          card: "#22372D",
          elevated: "#2A4034",
          border: "#2F4A3C",
          gold: "#D9A441",
          sage: "#A9C6AE",
          safe: "#6BBF8E",
          warn: "#E6A15A",
          critical: "#D87568",
          text: "#E8E8D8",
          muted: "#A9B5A8",
          dim: "#7D8F82",
        },
      },
      fontFamily: {
        sans: ["Inter", "Segoe UI", "system-ui", "-apple-system", "sans-serif"],
        mono: ["JetBrains Mono", "Cascadia Code", "Consolas", "ui-monospace", "SFMono-Regular", "monospace"],
      },
      boxShadow: {
        panel: "0 1px 0 0 rgba(232, 232, 216, 0.04) inset, 0 8px 24px -12px rgba(8, 16, 12, 0.45)",
      },
    },
  },
  plugins: [],
};

export default config;
