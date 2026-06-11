import type { Metadata } from "next";
import "./globals.css";

export const metadata: Metadata = {
  title: "secret-leak-guard",
  description: "screen-aware secret leak detection, built on screenpipe",
};

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="en">
      <body>{children}</body>
    </html>
  );
}
