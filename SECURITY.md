# Security Policy — Neat (`neat.exchange`)

## Reporting a Vulnerability

Please report security, privacy, cryptography, or smart-contract vulnerabilities privately via:
- **GitHub Security Advisories:** https://github.com/legend-2134/neat-v2/security/advisories/new
- **X / Twitter:** https://x.com/NEATSTRAT

Please include a minimal reproducible PoC, affected commit/contract/enclave, and impact assessment.

## Verified Mainnet Scope

| Component | Network | Address / ID | Status |
| :--- | :--- | :--- | :--- |
| **Immutable 0.50% SBF Fee Router (v2)** | Solana Mainnet | `4SwB5aiV3bQb2Pdzq7sUPW7B7nAjYwdbo56LZTXuEzyY` | OtterSec Verified ✅ · On-Chain `security.txt` · `Authority: none` |
| **Immutable 0.50% SBF Fee Router (v1 legacy)** | Solana Mainnet | `FJnLdBNxN9L44ZEe2vRzAu2TL6EDB8XAdK5GFBNtQewR` | Immutable (`Authority: none`) |
| **`$Neat` SPL Token** | Solana Mainnet | `62j4hTUNWYJLi3JTVanJuE9KYHJcpd7wrk3oYf5L9mMX` | Mint & Freeze Revoked |
| **`$Neat` Auto-Buyback & Burn Collector** | Solana Mainnet | `4k9zxa1PLucEeMrC5bof5Ba8u9kAEtobSET4qsQwD22k` | Live Autonomous Burn |
| **Neat Treasury** | Solana Mainnet | `2uXh3Urq31whgR8Qx9MNk5X8KbHkghZsJL6MGHBcZkxg` | Live (`0.25%`) |
| **Zcash Ironwood Queue (`v4.3`)** | Oasis Sapphire | `0x0643D4De15c50cd92FB2DdB0504e76E7EFc85Bbc` | Intel TDX (`rofl1qrcu3e3dvemydjpl5zt9ttc4725tp7adzqe579qq`) |
| **Monero P2P Queue (`v3.6`)** | Oasis Sapphire | `0xa92DE118F1740e5F3b1E908637b0488c247a0883` | Intel TDX (`rofl1qpug7t5fvvac635nmwdwr95x9jhmam5spgt5wnsy`) |
| **Railgun Queue (`v2.5.1`)** | Oasis Sapphire | `0xD6325BE49C5229aaF4FC4d949E7c3022d4A42eC3` | Burned ROFL Admin |

## Formal Verification

Core conservation, non-circumvention, shielding, dwell-overlap, double-send prevention, and refund-safety invariants are machine-checked in Lean 4 with zero `sorry`s under [`formal/NeatV2/`](formal/NeatV2/).
