/** @type {import('tailwindcss').Config} */
export default {
  content: ["./index.html", "./src/**/*.{js,ts,jsx,tsx}"],
  theme: {
    extend: {
      fontFamily: {
        display: ["'Space Grotesk'", "Inter", "ui-sans-serif", "system-ui"],
        body: ["'Space Grotesk'", "Inter", "ui-sans-serif", "system-ui"],
      },
      colors: {
        ink: "#0b162a",
        sky: "#14b8a6",
        dusk: "#1f2937",
        accent: "#f97316",
      },
      boxShadow: {
        soft: "0 18px 50px rgba(0, 0, 0, 0.15)",
      },
    },
  },
  plugins: [],
}
