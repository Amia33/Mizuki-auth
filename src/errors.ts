export const ERRCODES = {
  INVALID_SIGNATURE: "INVALID_SIGNATURE",
  EXPIRED_REQUEST: "EXPIRED_REQUEST",
  REPLAY_DETECTED: "REPLAY_DETECTED",
  RATE_LIMITED: "RATE_LIMITED",
  INVALID_BODY: "INVALID_BODY",
  INVALID_SLUG: "INVALID_SLUG",
  INVALID_HASH: "INVALID_HASH",
  UNSUPPORTED_HASH_PARAMS: "UNSUPPORTED_HASH_PARAMS",
  INVALID_PASSWORD: "INVALID_PASSWORD",
  PEPPER_CONFIG_ERROR: "PEPPER_CONFIG_ERROR",
  SERVICE_UNAVAILABLE: "SERVICE_UNAVAILABLE",
  VERIFY_ERROR: "VERIFY_ERROR",
} as const;

export type Errcode = (typeof ERRCODES)[keyof typeof ERRCODES];

export interface VerifyResponseBody {
  valid: boolean;
  errcode?: Errcode;
}

export function jsonResponse(status: number, body: unknown): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      "Content-Type": "application/json; charset=UTF-8",
      "Cache-Control": "no-store",
      "X-Content-Type-Options": "nosniff",
    },
  });
}

export function errorResponse(status: number, errcode: Errcode): Response {
  return jsonResponse(status, {
    valid: false,
    errcode,
  } satisfies VerifyResponseBody);
}
