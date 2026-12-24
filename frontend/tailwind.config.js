/** @type {import('tailwindcss').Config} */
module.exports = {
  content: ["./src/**/*.{js,ts,jsx,tsx,mdx}"],
  theme: {
    extend: {
      colors: {
        canvas: "#0B0F17",
        panel: "#111827",
        panelElevated: "#162032",
        borderSubtle: "#1F2937",
      },
    },
  },
  plugins: [],
};
