import type { Metadata } from "next";
import "./globals.css";

export const metadata: Metadata = {
  title: "ResiNet-IDAM | Enterprise IT-OT Intrusion Defense & Zero-Trust Platform",
  description:
    "An Adaptive Deep Learning and Zero-Trust Framework for Detecting Zero-Day Intrusions in IT-OT Hybrid Critical Infrastructures.",
};

export default function RootLayout({
  children,
}: Readonly<{
  children: React.ReactNode;
}>) {
  return (
    <html lang="en" className="dark">
      <body className="min-h-screen bg-[#090d16] font-sans text-slate-200 antialiased selection:bg-blue-500/30 selection:text-blue-100">
        {children}
      </body>
    </html>
  );
}
