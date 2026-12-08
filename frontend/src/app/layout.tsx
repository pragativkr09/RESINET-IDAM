import type { Metadata } from "next";
import "./globals.css";

export const metadata: Metadata = {
  title: "ResiNet-IDAM | IT-OT Security Management Platform",
  description:
    "Adaptive Deep Learning and Zero-Trust Security Management for IT-OT Hybrid Infrastructures.",
};

export default function RootLayout({
  children,
}: Readonly<{
  children: React.ReactNode;
}>) {
  return (
    <html lang="en" className="dark">
      <body className="min-h-screen bg-[#14231D] font-sans text-[#E8E8D8] antialiased selection:bg-[#D9A441]/30 selection:text-[#E8E8D8]">
        {children}
      </body>
    </html>
  );
}
