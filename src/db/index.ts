import { Pool } from '@neondatabase/serverless';
import { drizzle, type NeonDatabase } from 'drizzle-orm/neon-serverless';
import * as schema from './schema';

export type VaultDatabase = NeonDatabase<typeof schema>;

let cachedPool: Pool | null = null;
let cachedDb: VaultDatabase | null = null;

export function getDb(): VaultDatabase {
  if (cachedDb) return cachedDb;

  const databaseUrl = process.env.DATABASE_URL;
  if (!databaseUrl) {
    throw new Error('DATABASE_URL environment variable is required');
  }

  cachedPool = new Pool({ connectionString: databaseUrl });
  cachedDb = drizzle(cachedPool, { schema });
  return cachedDb;
}
