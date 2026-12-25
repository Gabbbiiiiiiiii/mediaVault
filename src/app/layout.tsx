import type { Metadata, Viewport } from 'next';
import { JetBrains_Mono, Plus_Jakarta_Sans } from 'next/font/google';
import { PwaProvider } from '@/components/PwaProvider';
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

export const viewport: Viewport = {
  width: 'device-width',
  initialScale: 1,
  viewportFit: 'cover',
  themeColor: '#06080f',
  colorScheme: 'dark',
};

export const metadata: Metadata = {
  applicationName: 'MediaVault',
  title: 'MediaVault — Private Cloud Media Storage',
  description:
    'Encrypted-in-transit, strictly private offline-capable vault for millions of images, videos, files, and zero-knowledge passwords.',
  appleWebApp: {
    capable: true,
    statusBarStyle: 'black-translucent',
    title: 'MediaVault',
  },
  icons: {
    icon: [
      { url: '/icon.svg', type: 'image/svg+xml' },
      { url: '/icons/icon-192.png', sizes: '192x192', type: 'image/png' },
      { url: '/icons/icon-512.png', sizes: '512x512', type: 'image/png' },
    ],
    apple: [{ url: '/icons/apple-touch-icon.png', sizes: '180x180', type: 'image/png' }],
  },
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
        <PwaProvider>{children}</PwaProvider>
      </body>
    </html>
  );
}
