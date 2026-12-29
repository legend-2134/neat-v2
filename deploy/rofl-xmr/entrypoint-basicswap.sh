#!/bin/bash
set -euo pipefail

DATADIR="${DATADIRS:-/coindata}"
BINDIR="/opt/bs-bin"
mkdir -p "$DATADIR"
chown -R swap_user:swap_user "$DATADIR"

if [ ! -f "$DATADIR/basicswap.json" ]; then
  echo "[neat-basicswap] First boot inside TDX — initializing BasicSwap 0.19.7 --light..."
  gosu swap_user basicswap-prepare \
    --datadir="$DATADIR" \
    --bindir="$BINDIR" \
    --mainnet \
    --light \
    --nocores \
    --withcoin=particl,bitcoin,litecoin,monero,ethereum \
    --btc-mode=electrum \
    --ltc-mode=electrum \
    --btc-electrum-server=electrum.blockstream.info:50002:s \
    --ltc-electrum-server=electrum-ltc.bysh.me:50002:s \
    --xmrrestoreheight=3560000 \
    --walletrestoretime=-1 \
    --trustremotenode=false \
    --htmlhost=127.0.0.1 \
    --wshost=none \
    --disable-client-auth

  # Pin reliable public Ethereum RPC and remote Monero daemon inside basicswap.json
  python3 - "$DATADIR/basicswap.json" <<'PY'
import json, sys
p = sys.argv[1]
with open(p, "r") as f:
    cfg = json.load(f)
cc = cfg.setdefault("chainclients", {})
if "monero" in cc:
    cc["monero"]["manage_daemon"] = False
    cc["monero"]["rpchost"] = "node.sethforprivacy.com"
    cc["monero"]["rpcport"] = 443
    cc["monero"]["rpcssl"] = True
    cc["monero"]["trusted_daemon"] = False
if "ethereum" in cc:
    cc["ethereum"]["manage_daemon"] = False
    cc["ethereum"]["rpc_url"] = "https://ethereum-rpc.publicnode.com"
with open(p, "w") as f:
    json.dump(cfg, f, indent=2)
PY
  chown -R swap_user:swap_user "$DATADIR"
fi

exec gosu swap_user basicswap-run -datadir="$DATADIR"
