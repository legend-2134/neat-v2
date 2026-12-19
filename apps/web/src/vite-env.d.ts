/// <reference types="vite/client" />
interface ImportMetaEnv {
  readonly VITE_AFFILIATE_THORNAME?: string;
  readonly VITE_AFFILIATE_BPS?: string;
  readonly VITE_XMR_PTLC_PROGRAM_ID?: string;
  readonly VITE_MEMOLESS_RELAY_URL?: string;
}
interface ImportMeta {
  readonly env: ImportMetaEnv;
}
