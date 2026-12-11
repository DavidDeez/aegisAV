/** @type {import('tailwindcss').Config} */
export default {
  darkMode: "class",
  content: ["./index.html", "./src/**/*.{ts,tsx}"],
  theme: {
    extend: {
      colors: {
        obsidian: "#090c10",
        charcoal: "#11161d",
        slatepanel: "#161d27",
      },
    },
  },
  plugins: [],
};
