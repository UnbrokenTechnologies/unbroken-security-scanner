import type { Config } from "tailwindcss";

const config: Config = {
  darkMode: "class",
  content: ["./src/**/*.{js,ts,jsx,tsx,mdx}"],
  theme: {
    extend: {
      colors: {
        navy: {
          950: "#090F1E",
          900: "#0F172A",
          800: "#1E293B",
        },
        cyanbrand: {
          400: "#22D3EE",
          500: "#06B6D4",
          600: "#0891B2",
        },
      },
    },
  },
  plugins: [],
};

export default config;
