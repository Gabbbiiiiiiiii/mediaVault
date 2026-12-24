import type { Metadata } from 'next';
import { JetBrains_Mono, Plus_Jakarta_Sans } from 'next/font/google';
import './globals.css';

const plusJakarta = Plus_Jakarta_Sans({
  subsets: ['latin'],
  weight: ['400', '500', '600', '700'],
  variable: '--font-plus-jakarta',
  display: 'swap',
});

const jetbrainsMono = JetBrains_Mono({
  subsets: ['latin'],
  weight: ['400', '500'],
  variable: '--font-jetbrains-mono',
  display: 'swap',
});

const r2PreconnectOrigin = (() => {
  const endpoint = process.env.R2_ENDPOINT;
  if (!endpoint) return null;
  try {
    return new URL(endpoint).origin;
  } catch {
    return null;
  }
})();

export const metadata: Metadata = {
  title: 'MediaVault — Private Cloud Media Storage',
  description:
    'Encrypted-in-transit, strictly private vault for millions of images, videos, and files.',
};

export default function RootLayout({
  children,
}: Readonly<{
  children: React.ReactNode;
}>) {
  return (
    <html lang="en" className={`dark ${plusJakarta.variable} ${jetbrainsMono.variable}`}>
      <head>
        {r2PreconnectOrigin ? (
          <>
            <link rel="preconnect" href={r2PreconnectOrigin} crossOrigin="anonymous" />
            <link rel="dns-prefetch" href={r2PreconnectOrigin} />
          </>
        ) : null}
      </head>
      <body className="min-h-screen bg-[#06080f] font-sans text-slate-100 antialiased selection:bg-indigo-500/30 selection:text-indigo-100">
        {children}
      </body>
    </html>
  );
}
