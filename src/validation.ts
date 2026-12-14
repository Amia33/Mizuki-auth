// Shape and value checks for the verify request body (`user_input`, `desired_hash`).
const USER_INPUT_PATTERN = /^[A-Za-z0-9!@#$%^&*]+$/;
const MAX_PASSWORD_LENGTH = 128;
const MAX_HASH_LENGTH = 512;

export type VerifyPayload = {
  userInput: string;
  desiredHash: string;
};

export const parseVerifyPayload = (payload: unknown): VerifyPayload | null => {
  if (
    typeof payload !== "object" ||
    payload === null ||
    Array.isArray(payload)
  ) {
    return null;
  }

  const { user_input: userInput, desired_hash: desiredHash } =
    payload as Record<string, unknown>;

  if (typeof userInput !== "string" || typeof desiredHash !== "string") {
    return null;
  }

  if (
    userInput.length === 0 ||
    userInput.length > MAX_PASSWORD_LENGTH ||
    !USER_INPUT_PATTERN.test(userInput) ||
    desiredHash.length > MAX_HASH_LENGTH ||
    !desiredHash.startsWith("$argon2id$")
  ) {
    return null;
  }

  return { userInput, desiredHash };
};
