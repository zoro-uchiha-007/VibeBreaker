import type { Metadata } from "next";
import Link from "next/link";
import { Space_Grotesk, Inter, JetBrains_Mono } from "next/font/google";
import "./globals.css";
import { Header } from "@/components/Header";

const spaceGrotesk = Space_Grotesk({
  subsets: ["latin"],
  variable: "--font-space",
  display: "swap",
});

const inter = Inter({
  subsets: ["latin"],
  variable: "--font-inter",
  display: "swap",
});

const jetbrainsMono = JetBrains_Mono({
  subsets: ["latin"],
  variable: "--font-mono",
  display: "swap",
});

export const metadata: Metadata = {
  title: "VibeBreaker — Security Scanner for Vibe-Coded Apps",
  description:
    "Static security scanner for AI-generated apps. Plain-English findings, masked secrets, coverage transparency, and copy-paste AI fix prompts.",
};

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html
      lang="en"
      className={`dark ${spaceGrotesk.variable} ${inter.variable} ${jetbrainsMono.variable}`}
    >
      <body className="min-h-screen bg-canvas font-sans text-slate-100 antialiased">
        <a
          href="#main-content"
          className="sr-only focus:not-sr-only focus:fixed focus:left-3 focus:top-3 focus:z-50 focus:rounded-md focus:bg-lime-400 focus:px-3 focus:py-2 focus:text-sm focus:font-semibold focus:text-slate-950"
        >
          Skip to main content
        </a>
        <Header />
        <main id="main-content" className="mx-auto max-w-6xl px-4 py-8 sm:py-10">
          {children}
        </main>
        <footer className="mt-12 border-t border-slate-800/80 bg-[#07090D]/60">
          <div className="mx-auto flex max-w-6xl flex-wrap items-center justify-between gap-3 px-4 py-5 text-xs text-slate-400">
            <span>
              VibeBreaker · Static &amp; non-destructive checks only · Results never guarantee an app is 100% secure.
            </span>
            <div className="flex items-center gap-4">
              <Link href="/privacy" className="hover:text-lime-300">
                Privacy
              </Link>
              <Link href="/terms" className="hover:text-lime-300">
                Terms
              </Link>
            </div>
          </div>
        </footer>
      </body>
    </html>
  );
}
