import { PrismaPg } from "@prisma/adapter-pg";
import { PrismaClient } from "../generated/prisma/client.js";

/**
 * One PrismaClient per process. Queries are always parameterized by Prisma;
 * never build SQL from strings ($queryRawUnsafe / $executeRawUnsafe are banned).
 */
export function createPrismaClient(databaseUrl: string): PrismaClient {
  return new PrismaClient({ adapter: new PrismaPg({ connectionString: databaseUrl }) });
}

export type { PrismaClient };
