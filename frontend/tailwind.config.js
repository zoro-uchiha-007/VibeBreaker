/** @type {import('tailwindcss').Config} */
module.exports = {
  content: ["./src/**/*.{js,ts,jsx,tsx,mdx}"],
  theme: {
    extend: {
      colors: {
        canvas: "#07090D",
        panel: "#0E131B",
        panelElevated: "#141B26",
        borderSubtle: "#1F2937",
        accent: "#A3E635",
      },
      fontFamily: {
        display: ["var(--font-space)", "ui-sans-serif", "system-ui", "sans-serif"],
        sans: ["var(--font-inter)", "ui-sans-serif", "system-ui", "sans-serif"],
        mono: ["var(--font-mono)", "ui-monospace", "SFMono-Regular", "monospace"],
      },
      keyframes: {
        "scan-sweep": {
          "0%": { transform: "translateX(-100%)" },
          "100%": { transform: "translateX(260%)" },
        },
        "drop-glow": {
          "0%, 100%": { borderColor: "rgba(163, 230, 53, 0.35)" },
          "50%": { borderColor: "rgba(163, 230, 53, 0.85)" },
        },
      },
      animation: {
        "scan-sweep": "scan-sweep 1.35s ease-in-out infinite",
        "drop-glow": "drop-glow 2.2s ease-in-out infinite",
      },
    },
  },
  plugins: [],
};
