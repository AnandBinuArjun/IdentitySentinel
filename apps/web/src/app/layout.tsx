import React from "react";
import "./globals.css";

export const metadata = {
  title: "IdentitySentinel — Hybrid Identity Security & Governance Console",
  description:
    "Read-only-first Hybrid Identity Security Platform for Active Directory, Microsoft Entra ID, AWS IAM, PAM, IGA, ITDR, Zero Trust, Splunk SIEM, and Simulated ICS/OT.",
};

export default function RootLayout({
  children,
}: {
  children: React.ReactNode;
}) {
  return (
    <html lang="en" className="dark">
      <body className="min-h-screen bg-[#0B1220] text-[#F1F5F9] antialiased">
        {children}
      </body>
    </html>
  );
}
