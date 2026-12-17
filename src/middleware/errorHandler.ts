import type { ErrorRequestHandler, RequestHandler } from "express";
import type { Logger } from "pino";

export const notFound: RequestHandler = (_req, res) => {
  res.status(404).json({ error: "Not found" });
};

type HttpishError = { status?: unknown; type?: unknown };

/**
 * What a 500 writes to the log. Prisma error messages (and so their stacks, whose first line is
 * the message) can repeat query arguments such as an email, so for Prisma errors only the class
 * name and error code are kept. Other errors keep their message and stack for debugging.
 */
export function loggableError(err: unknown): Record<string, unknown> {
  if (!(err instanceof Error)) return { name: typeof err };
  const code = "code" in err && typeof err.code === "string" ? err.code : undefined;
  if (err.name.startsWith("PrismaClient") || /prisma/i.test(err.message)) return { name: err.name, code };
  return { name: err.name, code, message: err.message, stack: err.stack };
}

/**
 * Last-resort handler. Clients only ever see a short generic message;
 * the error goes to the server log (see loggableError for what is kept).
 */
export function errorHandler(logger: Logger): ErrorRequestHandler {
  return (err, req, res, _next) => {
    const e = (typeof err === "object" && err !== null ? err : {}) as HttpishError;

    let status = 500;
    let message = "Internal server error";
    if (e.type === "entity.parse.failed") {
      status = 400;
      message = "Malformed request body";
    } else if (e.type === "entity.too.large") {
      status = 413;
      message = "Request body too large";
    } else if (typeof e.status === "number" && e.status >= 400 && e.status < 500) {
      status = e.status;
      message = "Bad request";
    }

    const log = req.log ?? logger;
    if (status >= 500) log.error({ error: loggableError(err) }, "unhandled error");
    else log.warn({ status, type: e.type }, "request rejected");

    if (res.headersSent) return;
    res.status(status).json({ error: message });
  };
}
