// Small input validators. They throw ApiError 400 VALIDATION_ERROR naming the offending field.

import { ApiError } from "./errors.mjs";

const bad = (field, msg) => new ApiError(400, "VALIDATION_ERROR", `${field}: ${msg}`);

export function object(value, field = "body") {
  if (value === null || typeof value !== "object" || Array.isArray(value)) throw bad(field, "must be a JSON object");
  return value;
}

export function str(obj, field, { required = true, min = 1, max = 256, pattern } = {}) {
  const v = obj[field];
  if (v === undefined || v === null || v === "") {
    if (required) throw bad(field, "is required");
    return undefined;
  }
  if (typeof v !== "string") throw bad(field, "must be a string");
  if (v.length < min || v.length > max) throw bad(field, `must be ${min}-${max} characters`);
  if (pattern && !pattern.test(v)) throw bad(field, "has an invalid format");
  return v;
}

export function oneOf(obj, field, values, { required = true } = {}) {
  const v = obj[field];
  if (v === undefined || v === null) {
    if (required) throw bad(field, "is required");
    return undefined;
  }
  if (!values.includes(v)) throw bad(field, `must be one of ${values.join(", ")}`);
  return v;
}

export function integer(obj, field, { required = true, min = 0, max = Number.MAX_SAFE_INTEGER } = {}) {
  const v = obj[field];
  if (v === undefined || v === null) {
    if (required) throw bad(field, "is required");
    return undefined;
  }
  if (!Number.isInteger(v) || v < min || v > max) throw bad(field, `must be an integer between ${min} and ${max}`);
  return v;
}

export function bool(obj, field, { required = false } = {}) {
  const v = obj[field];
  if (v === undefined || v === null) {
    if (required) throw bad(field, "is required");
    return undefined;
  }
  if (typeof v !== "boolean") throw bad(field, "must be a boolean");
  return v;
}

export function array(obj, field, { required = true, max = 1000 } = {}) {
  const v = obj[field];
  if (v === undefined || v === null) {
    if (required) throw bad(field, "is required");
    return undefined;
  }
  if (!Array.isArray(v) || v.length > max) throw bad(field, `must be an array of at most ${max} items`);
  return v;
}

export const EMAIL = /^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$/;
export const SHA256_HEX = /^[0-9a-fA-F]{64}$/;
export const SEMVER = /^\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?$/;
export const ISO_DATE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})$/;

export function parseLimit(query, def = 50, max = 500) {
  const n = Number.parseInt(query.limit ?? "", 10);
  return Number.isFinite(n) && n > 0 ? Math.min(n, max) : def;
}
export function parseOffset(query) {
  const n = Number.parseInt(query.offset ?? "", 10);
  return Number.isFinite(n) && n > 0 ? n : 0;
}
