#!/bin/bash
set -euo pipefail

DATADIR="${DATADIRS:-/coindata}"
STATE_DIR="${STATE_DIR:-/data}"
APPD_SOCK="${ROFL_APPD_SOCKET:-/run/rofl-appd.sock}"
BINDIR="/opt/bs-bin"
INIT_MARKER="$DATADIR/.neat_init_complete_v354"

mkdir -p "$DATADIR" "$STATE_DIR"
chown -R swap_user:swap_user "$DATADIR"

if [ ! -S "$APPD_SOCK" ]; then
  echo "[neat-xmr-tdx] FATAL: missing $APPD_SOCK (fail closed)" >&2
  exit 1
fi

if [ ! -f "$INIT_MARKER" ]; then
  echo "[neat-xmr-tdx] Initializing KMS-seeded BasicSwap 0.19.7 --light inside TDX (stdout silenced)..."
  /opt/venv/bin/python - "$APPD_SOCK" "$DATADIR" "$BINDIR" <<'PY'
import json, os, socket, subprocess, sys
from basicswap.contrib.mnemonic import Mnemonic

sock_path, datadir, bindir = sys.argv[1], sys.argv[2], sys.argv[3]

def read_http_uds(sock_path: str, payload: bytes) -> dict:
    req = (
        b"POST /rofl/v1/keys/generate HTTP/1.1\r\n"
        b"Host: localhost\r\n"
        b"Content-Type: application/json\r\n"
        + f"Content-Length: {len(payload)}\r\nConnection: close\r\n\r\n".encode()
        + payload
    )
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
        s.settimeout(20.0)
        s.connect(sock_path)
        s.sendall(req)
        chunks = []
        while True:
            buf = s.recv(4096)
            if not buf:
                break
            chunks.append(buf)
    raw = b"".join(chunks)
    sep = raw.find(b"\r\n\r\n")
    if sep < 0:
        raise RuntimeError("malformed appd response")
    hdr = raw[:sep].decode("latin1").lower()
    body_bytes = raw[sep + 4:]
    if "transfer-encoding: chunked" in hdr:
        out = bytearray()
        pos = 0
        while pos < len(body_bytes):
            crlf = body_bytes.find(b"\r\n", pos)
            if crlf < 0:
                break
            sz = int(body_bytes[pos:crlf].split(b";", 1)[0].strip(), 16)
            pos = crlf + 2
            if sz == 0:
                break
            out.extend(body_bytes[pos:pos + sz])
            pos += sz + 2
        body_bytes = bytes(out)
    return json.loads(body_bytes.decode())

# Only run basicswap-prepare if basicswap.json does not already exist (idempotent across upgrades)
cfg_path = os.path.join(datadir, "basicswap.json")
if not os.path.exists(cfg_path):
    payload = json.dumps({"key_id": "neat-xmr-basicswap-seed-v3", "kind": "raw-256"}).encode()
    body = read_http_uds(sock_path, payload)
    key_hex = body["key"].removeprefix("0x")
    seed_bytes = bytes.fromhex(key_hex)
    if len(seed_bytes) != 32:
        raise RuntimeError("unexpected KMS seed length")
    mnemonic_phrase = Mnemonic("english").to_mnemonic(seed_bytes)

    cmd = [
        "gosu", "swap_user", "basicswap-prepare",
        f"--datadir={datadir}",
        f"--bindir={bindir}",
        "--mainnet",
        "--light",
        "--nocores",
        "--withcoin=particl,bitcoin,litecoin,monero,ethereum",
        "--btc-mode=electrum",
        "--ltc-mode=electrum",
        "--btc-electrum-server=electrum.blockstream.info:50002:s",
        "--ltc-electrum-server=electrum-ltc.bysh.me:50002:s",
        "--xmrrestoreheight=3560000",
        "--walletrestoretime=-1",
        "--trustremotenode=false",
        "--htmlhost=127.0.0.1",
        "--wshost=none",
        "--disable-client-auth",
        "--particl_mnemonic",
    ]
    res = subprocess.run(
        cmd,
        input=(mnemonic_phrase + "\n").encode(),
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        check=False,
    )
    mnemonic_phrase = ""
    seed_bytes = b""
    if res.returncode != 0:
        raise RuntimeError(f"basicswap-prepare exited with code {res.returncode}")

# Patch basicswap.json atomically on initial setup
with open(cfg_path, "r") as f:
    cfg = json.load(f)

cfg["min_delay_event"] = 90
cfg["max_delay_event"] = 120
cc = cfg.setdefault("chainclients", {})
if "ethereum" in cc:
    cc["ethereum"]["manage_daemon"] = False
    cc["ethereum"]["rpc_url"] = "https://ethereum-rpc.publicnode.com"

tmp_cfg = cfg_path + ".tmp"
with open(tmp_cfg, "w") as f:
    json.dump(cfg, f, indent=2)
    f.flush()
    os.fsync(f.fileno())
os.replace(tmp_cfg, cfg_path)
PY
  chown -R swap_user:swap_user "$DATADIR"
  touch "$INIT_MARKER"
  echo "[neat-xmr-tdx] BasicSwap v3.6 config + KMS wallet initialized cleanly."
fi

# Run Monero RPC + LTC Electrum health probe & failover on EVERY boot (OUTSIDE $INIT_MARKER — fixes P0-11, P1-10 & Blind XMR Red-Team P1!)
# Strictly partition BasicSwap sweep Monero daemon (sethforprivacy/stackwallet) away from neat-xmr-rofl's
# lock observer list (cakewallet/monerodevs/kernal) so NO single RPC operator sees both Lock B lookup & Sweep broadcast!
/opt/venv/bin/python - "$DATADIR" <<'PY'
import json, os, socket, ssl, sys, urllib.request
cfg_path = os.path.join(sys.argv[1], "basicswap.json")
if not os.path.exists(cfg_path):
    sys.exit(0)
with open(cfg_path, "r") as f:
    cfg = json.load(f)
cfg["min_delay_event"] = 90
cfg["max_delay_event"] = 120
cc = cfg.setdefault("chainclients", {})
if "monero" in cc:
    cc["monero"]["manage_daemon"] = False
    # Strictly disjoint from MONERO_RPC_URLS observer set (cakewallet/monerodevs/kernal)
    xmr_candidates = [
        ("https://node.sethforprivacy.com", 443),
        ("https://monero.stackwallet.com", 18081),
        ("https://nodes.hashvault.pro", 18081),
    ]
    chosen_host, chosen_port = xmr_candidates[0]
    for cand_host, cand_port in xmr_candidates:
        try:
            req = urllib.request.Request(
                f"{cand_host}:{cand_port}/get_height",
                headers={"User-Agent": "neat-xmr-rofl/3.6"},
            )
            with urllib.request.urlopen(req, timeout=5) as resp:
                if resp.status == 200:
                    data = json.loads(resp.read().decode("utf-8", "ignore"))
                    if data.get("status") == "OK" and int(data.get("height", 0)) > 3500000:
                        chosen_host, chosen_port = cand_host, cand_port
                        break
        except Exception:
            continue
    cc["monero"]["rpchost"] = chosen_host
    cc["monero"]["rpcport"] = chosen_port
    cc["monero"].pop("rpcssl", None)
    cc["monero"]["trusted_daemon"] = False

def probe_electrum_dicts(candidates):
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    ok = []
    for host, port in candidates:
        try:
            with socket.create_connection((host, port), timeout=4) as sock:
                with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                    ssock.settimeout(4)
                    ssock.sendall(b'{"id":1,"method":"blockchain.headers.subscribe","params":[]}\n')
                    resp = ssock.recv(1024).decode("utf-8", "ignore")
                    if '"height"' in resp:
                        ok.append({"host": host, "port": port, "ssl": True})
        except Exception:
            continue
    return ok

if "litecoin" in cc:
    ltc_ok = probe_electrum_dicts([
        ("litecoin.stackwallet.com", 20063),
        ("electrum.ltc.xurious.com", 50002),
        ("electrum-ltc.bysh.me", 50002),
        ("backup.electrum-ltc.org", 443),
    ])
    if not ltc_ok:
        ltc_ok = [
            {"host": "litecoin.stackwallet.com", "port": 20063, "ssl": True},
            {"host": "electrum.ltc.xurious.com", "port": 50002, "ssl": True},
        ]
    cc["litecoin"]["electrum_clearnet_servers"] = ltc_ok
    cc["litecoin"].pop("electrum_server", None)

if "bitcoin" in cc:
    btc_ok = probe_electrum_dicts([
        ("bitcoin.stackwallet.com", 50002),
        ("electrum.blockstream.info", 50002),
        ("electrum.emzy.de", 50002),
    ])
    if not btc_ok:
        btc_ok = [{"host": "electrum.blockstream.info", "port": 50002, "ssl": True}]
    cc["bitcoin"]["electrum_clearnet_servers"] = btc_ok
    cc["bitcoin"].pop("electrum_server", None)
tmp_cfg = cfg_path + ".tmp"
with open(tmp_cfg, "w") as f:
    json.dump(cfg, f, indent=2)
    f.flush()
    os.fsync(f.fileno())
os.replace(tmp_cfg, cfg_path)
PY
chown swap_user:swap_user "$DATADIR/basicswap.json" 2>/dev/null || true

# Run boot SQLite refresh strictly as `swap_user` (NEVER root — fixes XMR-P1-3 -wal ownership trap!)
# and scope `is_funded = 1` strictly to funded or recent 64 addresses (fixes XMR-P1-4 O(N) Electrum ban!).
if [ -f "$DATADIR/db.sqlite" ]; then
  gosu swap_user /opt/venv/bin/python - "$DATADIR/db.sqlite" <<'PY' || true
import sqlite3, sys
con = sqlite3.connect(sys.argv[1], timeout=5)
con.execute("""
  UPDATE wallet_addresses SET is_funded = 1
  WHERE coin_type IN (1, 3) AND ever_used = 1 AND (
    cached_balance > 0
    OR rowid > COALESCE((SELECT MAX(rowid) - 64 FROM wallet_addresses WHERE coin_type IN (1, 3)), 0)
  )
""")
con.commit()
con.close()
PY
fi
# Reclaim any old persistent bs_stdout.log from 4 GiB TDX disk (fixes XMR-P1-3 ENOSPC!)
rm -f "$DATADIR/bs_stdout.log" 2>/dev/null || true

# Supervised dual-process lifecycle (fixes P2-8 swallowed exit code & ordered drain):
BS_PID=""
ROFL_PID=""

shutdown_gracefully() {
  echo "[neat-xmr-tdx] Received shutdown signal; draining neat-xmr-rofl before stopping basicswap-run..."
  if [ -n "$ROFL_PID" ]; then
    kill -TERM "$ROFL_PID" 2>/dev/null || true
    for _ in 1 2 3 4 5 6 7 8 9 10; do
      kill -0 "$ROFL_PID" 2>/dev/null || break
      sleep 1
    done
    wait "$ROFL_PID" 2>/dev/null || true
  fi
  if [ -n "$BS_PID" ]; then
    kill -TERM "$BS_PID" 2>/dev/null || true
    wait "$BS_PID" 2>/dev/null || true
  fi
  exit 0
}
trap shutdown_gracefully SIGTERM SIGINT

rm -f "$DATADIR/.pids" 2>/dev/null || true
# Route BasicSwap stdout/stderr to ephemeral /dev/null (BasicSwap already maintains its own rotated log)
# so logs can NEVER exhaust the 4 GiB persistent TDX volume (fixes XMR-P1-3!).
gosu swap_user basicswap-run -datadir="$DATADIR" >/dev/null 2>&1 &
BS_PID=$!

/app/neat-xmr-rofl "$@" &
ROFL_PID=$!

# Preserve REAL child exit code (fixes P2-8 / Codex M4!)
if wait -n "$BS_PID" "$ROFL_PID"; then
  EXIT_CODE=0
else
  EXIT_CODE=$?
fi
echo "[neat-xmr-tdx] Supervised child exited (code=$EXIT_CODE); stopping sibling cleanly before restart..." >&2
kill -TERM "$ROFL_PID" "$BS_PID" 2>/dev/null || true
wait "$ROFL_PID" 2>/dev/null || true
wait "$BS_PID" 2>/dev/null || true
exit "${EXIT_CODE:-1}"
