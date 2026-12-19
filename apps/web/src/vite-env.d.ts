/// <reference types="vite/client" />
interface ImportMetaEnv {
  readonly VITE_AFFILIATE_THORNAME?: string;
  readonly VITE_AFFILIATE_BPS?: string;
  readonly VITE_XMR_PTLC_PROGRAM_ID?: string;
  readonly VITE_MEMOLESS_RELAY_URL?: string;
  readonly VITE_TURNSTILE_SITEKEY?: string;
  readonly VITE_OTC_BOARD_URL?: string;
}
interface ImportMeta {
  readonly env: ImportMetaEnv;
}
