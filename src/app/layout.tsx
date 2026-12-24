import type { Metadata } from 'next';
import './globals.css';

export const metadata: Metadata = {
  title: 'MediaVault — Private Cloud Media Storage',
  description: 'Encrypted-in-transit, strictly private vault for millions of images, videos, and files.',
};

export default function RootLayout({
  children,
}: Readonly<{
  children: React.ReactNode;
}>) {
  return (
    <html lang="en" className="dark">
      <body className="min-h-screen bg-[#090b10] text-slate-100 antialiased">
        {children}
      </body>
    </html>
  );
}
