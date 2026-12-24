import type { Metadata } from 'next';
import { AdminPortalPage } from '@/components/AdminPortalPage';

export const metadata: Metadata = {
  title: 'Admin Portal — MediaVault',
  description: 'Server-verified administrator console and developer billing monitor for MediaVault.',
  robots: {
    index: false,
    follow: false,
  },
};

export default function AdminRoutePage() {
  return <AdminPortalPage />;
}
