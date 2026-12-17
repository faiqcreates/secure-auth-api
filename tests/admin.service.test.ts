import { describe, expect, it, vi } from "vitest";
import { ADMIN_PAGE_MAX } from "../src/modules/admin/admin.schemas.js";
import { createAdminService, type AdminDb } from "../src/modules/admin/admin.service.js";
import { PUBLIC_USER_SELECT, type PublicUser } from "../src/modules/users/users.service.js";

const row = (i: number): PublicUser => ({
  id: `00000000-0000-4000-8000-${String(i).padStart(12, "0")}`,
  email: `u${i}@example.com`,
  role: "USER",
  emailVerifiedAt: null,
  createdAt: new Date(1_700_000_000_000 + i),
});

function fakeDb(rows: PublicUser[]) {
  const findMany = vi.fn<AdminDb["user"]["findMany"]>(async (args) => rows.slice(0, args.take));
  return { user: { findMany } } satisfies AdminDb;
}

describe("adminService.listUsers", () => {
  it("uses the explicit safe select and a stable order", async () => {
    const db = fakeDb([]);
    await createAdminService(db).listUsers({});
    const args = db.user.findMany.mock.calls[0]![0];
    expect(args.select).toEqual(PUBLIC_USER_SELECT);
    expect(args.select).not.toHaveProperty("passwordHash");
    expect(args.orderBy).toEqual([{ createdAt: "asc" }, { id: "asc" }]);
    expect(args).not.toHaveProperty("cursor");
  });

  it.each([
    [undefined, 21],
    [0, 2],
    [-5, 2],
    [1, 2],
    [50, 51],
    [ADMIN_PAGE_MAX, ADMIN_PAGE_MAX + 1],
    [10_000, ADMIN_PAGE_MAX + 1],
    [2.9, 3],
  ])("clamps limit %s to take %s, even if a caller skips the route schema", async (limit, take) => {
    const db = fakeDb([]);
    await createAdminService(db).listUsers({ limit });
    expect(db.user.findMany.mock.calls[0]![0].take).toBe(take);
  });

  it("passes the cursor with skip 1, so the cursor row is not repeated", async () => {
    const db = fakeDb([]);
    await createAdminService(db).listUsers({ cursor: row(1).id });
    expect(db.user.findMany.mock.calls[0]![0]).toMatchObject({ cursor: { id: row(1).id }, skip: 1 });
  });

  it("returns nextCursor only when an extra row exists", async () => {
    const full = await createAdminService(fakeDb([row(1), row(2), row(3)])).listUsers({ limit: 2 });
    expect(full.users.map((u) => u.id)).toEqual([row(1).id, row(2).id]);
    expect(full.nextCursor).toBe(row(2).id);

    const last = await createAdminService(fakeDb([row(1), row(2)])).listUsers({ limit: 2 });
    expect(last.nextCursor).toBeNull();
  });

  it("rebuilds each row, so extra fields from a misbehaving data layer never leak", async () => {
    const leaky = { ...row(1), passwordHash: "$argon2id$secret", failedLoginCount: 4, tokenHash: "f".repeat(64) };
    const page = await createAdminService(fakeDb([leaky as PublicUser])).listUsers({});
    expect(Object.keys(page.users[0]!).sort()).toEqual(["createdAt", "email", "emailVerifiedAt", "id", "role"]);
    expect(JSON.stringify(page)).not.toMatch(/argon2|failedLoginCount|tokenHash/);
  });
});
