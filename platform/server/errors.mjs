// Consistent API errors. The HTTP layer renders every ApiError as { error: { code, message, requestId } }.

export class ApiError extends Error {
  constructor(status, code, message, details) {
    super(message);
    this.name = "ApiError";
    this.status = status;
    this.code = code;
    this.details = details;
  }
}

export const badRequest = (message, code = "BAD_REQUEST", details) => new ApiError(400, code, message, details);
export const unauthenticated = (message = "Authentication required") => new ApiError(401, "UNAUTHENTICATED", message);
export const forbidden = (message = "Not permitted", code = "FORBIDDEN") => new ApiError(403, code, message);
export const notFound = (what = "Resource") => new ApiError(404, "NOT_FOUND", `${what} not found`);
export const conflict = (message, code = "CONFLICT") => new ApiError(409, code, message);
export const unprocessable = (message, code = "UNPROCESSABLE", details) => new ApiError(422, code, message, details);
export const notYetAvailable = (what) => new ApiError(501, "NOT_YET_AVAILABLE", `${what} is not configured; this capability is not yet available`);
