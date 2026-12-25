import type { MetadataRoute } from 'next';

export default function manifest(): MetadataRoute.Manifest {
  return {
    id: '/',
    name: 'MediaVault — Private Cloud Vault',
    short_name: 'MediaVault',
    description:
      'Strictly private, offline-capable vault for photos, videos, files, and zero-knowledge encrypted passwords.',
    start_url: '/?source=pwa',
    scope: '/',
    display: 'standalone',
    background_color: '#06080f',
    theme_color: '#06080f',
    categories: ['utilities', 'productivity', 'photo'],
    icons: [
      {
        src: '/icons/icon-192.png',
        sizes: '192x192',
        type: 'image/png',
        purpose: 'any',
      },
      {
        src: '/icons/icon-512.png',
        sizes: '512x512',
        type: 'image/png',
        purpose: 'any',
      },
      {
        src: '/icons/icon-maskable-192.png',
        sizes: '192x192',
        type: 'image/png',
        purpose: 'maskable',
      },
      {
        src: '/icons/icon-maskable-512.png',
        sizes: '512x512',
        type: 'image/png',
        purpose: 'maskable',
      },
    ],
    shortcuts: [
      {
        name: 'Upload Media',
        short_name: 'Upload',
        description: 'Upload photos, videos, or files (works offline)',
        url: '/?action=upload',
        icons: [{ src: '/icons/icon-192.png', sizes: '192x192', type: 'image/png' }],
      },
      {
        name: 'Password Vault',
        short_name: 'Passwords',
        description: 'Open zero-knowledge encrypted Password Vault',
        url: '/?section=passwords',
        icons: [{ src: '/icons/icon-192.png', sizes: '192x192', type: 'image/png' }],
      },
    ],
  };
}
