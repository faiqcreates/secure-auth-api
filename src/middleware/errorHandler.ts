import type { ErrorRequestHandler, RequestHandler } from "express";
import type { Logger } from "pino";

export const notFound: RequestHandler = (_req, res) => {
  res.status(404).json({ error: "Not found" });
};

type HttpishError = { status?: unknown; type?: unknown };

/**
 * Last-resort handler. Clients only ever see a short generic message;
 * the full error (with stack) goes to the server log.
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
    if (status >= 500) log.error({ err }, "unhandled error");
    else log.warn({ status, type: e.type }, "request rejected");

    if (res.headersSent) return;
    res.status(status).json({ error: message });
  };
}
