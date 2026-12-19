export function createRpcProxyHandler(opts?: {
  upstreamUrl?: string;
  allowedOrigin?: string;
  fetchImpl?: typeof fetch;
}): (req: unknown, res: unknown) => Promise<void>;
export default function handler(req: unknown, res: unknown): Promise<void>;
