import type { Metadata } from "next";
import "./globals.css";

export const metadata: Metadata = {
  title: "ResiNet-IDAM | Enterprise IT-OT Security Platform",
  description:
    "Adaptive Deep Learning and Zero-Trust Security Platform for IT-OT Hybrid Critical Infrastructures.",
};

export default function RootLayout({
  children,
}: Readonly<{
  children: React.ReactNode;
}>) {
  return (
    <html lang="en">
      <body className="min-h-screen bg-[#F5F7FA] font-sans text-[#172B43] antialiased selection:bg-[#142B4A]/15 selection:text-[#142B4A]">
        {children}
      </body>
    </html>
  );
}
