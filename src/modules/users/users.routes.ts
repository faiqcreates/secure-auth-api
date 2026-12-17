import { Router, type RequestHandler } from "express";
import { UNAUTHORIZED_RESPONSE } from "../../middleware/authenticate.js";
import type { UsersService } from "./users.service.js";

export function createUsersRouter(users: UsersService, authenticate: RequestHandler): Router {
  const router = Router();

  router.get("/me", authenticate, async (req, res) => {
    res.set("Cache-Control", "no-store");
    // The id comes only from the verified token, never from the query, params or body.
    const me = req.auth ? await users.getMe(req.auth.userId) : null;
    if (!me) {
      res.status(401).json(UNAUTHORIZED_RESPONSE);
      return;
    }
    res.status(200).json({ user: me });
  });

  return router;
}
