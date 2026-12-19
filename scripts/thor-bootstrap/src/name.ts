// THORName validation. Deliberately stricter than upstream
// (handler_manage_thorname.go IsValidTHORName = ^[a-zA-Z0-9+_-]+$, len <= 30):
// '_' and '+' are rejected here per project spec.

export const NAME_RE = /^[a-zA-Z0-9-]{1,30}$/;

export function isValidName(name: string): boolean {
  return typeof name === "string" && NAME_RE.test(name);
}

export function assertValidName(name: string): void {
  if (!isValidName(name)) {
    throw new Error(`invalid THORName "${name}": must match ${NAME_RE.source}`);
  }
}
