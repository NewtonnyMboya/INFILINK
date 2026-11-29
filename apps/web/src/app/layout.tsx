import type { Metadata } from "next";
import "./globals.css";

export const metadata: Metadata = {
  title: "INFILINK | Connected business infrastructure",
  description: "The secure workspace for INFILINK organizations, integrations and protocol operations."
};

export default function RootLayout({ children }: Readonly<{ children: React.ReactNode }>) {
  return (
    <html lang="en">
      <body>{children}</body>
    </html>
  );
}
