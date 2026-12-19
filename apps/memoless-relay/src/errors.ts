/** Error carrying an HTTP status and a stable machine-readable code for the client. */
export class RelayError extends Error {
  constructor(
    readonly status: number,
    readonly code: string,
    message: string,
    readonly headers: Record<string, string> = {},
    readonly details: Record<string, string> = {},
  ) {
    super(message);
    this.name = "RelayError";
  }
}

export const badRequest = (code: string, message: string): RelayError => new RelayError(400, code, message);
export const unavailable = (code: string, message: string): RelayError => new RelayError(503, code, message);
export const upstream = (code: string, message: string): RelayError => new RelayError(502, code, message);
