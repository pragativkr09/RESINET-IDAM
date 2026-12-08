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
        navy: {
          deep: "#0D1B2A",
          primary: "#142B4A",
          secondary: "#243F60",
          tint: "#EAF1F8",
        },
        surface: {
          bg: "#F5F7FA",
          card: "#FFFFFF",
          border: "#DCE4ED",
          ink: "#172B43",
          muted: "#64748B",
        },
        status: {
          success: "#24845A",
          warning: "#D99524",
          critical: "#D9534F",
        },
      },
      fontFamily: {
        sans: ["Inter", "Segoe UI", "system-ui", "-apple-system", "sans-serif"],
        mono: ["JetBrains Mono", "Cascadia Code", "Consolas", "ui-monospace", "SFMono-Regular", "monospace"],
      },
      boxShadow: {
        panel: "0 1px 2px 0 rgba(13, 27, 42, 0.05), 0 4px 12px -4px rgba(13, 27, 42, 0.06)",
      },
    },
  },
  plugins: [],
};

export default config;
