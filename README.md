# EVM RWA Vault & Merkle Payroll Security Audit Suite (Solidity 0.8.24 + Foundry)

[![Foundry Solidity 0.8.24 Exploit PoC & Fuzz Suite](https://github.com/mojtabits/evm-rwa-vault-audit-suite/actions/workflows/foundry-ci.yml/badge.svg)](https://github.com/mojtabits/evm-rwa-vault-audit-suite/actions/workflows/foundry-ci.yml)

End-to-end **Solidity `0.8.24` (`cancun`) Smart Contract Audit & Hardened Reference Implementation** demonstrating executable **Foundry Exploit PoCs**, **256-run Stateful Fuzzing**, **EIP-1153 Yul Transient Storage Reentrancy Locks**, **ERC-4626 Inflation Defense**, and **Compliant RWA Merkle Payroll/Dividend Distribution**.

## Contents

- **[`src/AllocatedGoldToken.sol`](src/AllocatedGoldToken.sol) + [`test/AllocatedGoldToken.t.sol`](test/AllocatedGoldToken.t.sol)** — Permissioned **Allocated Physical Gold RWA Token (`1 XAUg = 1g Gold`)** for EVM Base enforcing strict Proof-of-Reserve custody invariants (`totalSupply <= confirmedAllocatedGoldUnits`), idempotent off-chain ledger `allocationRefId` / `redemptionRefId` reconciliation, role-separated governance, allowlist/denylist transfer restrictions, emergency pause, and 256-run Foundry supply-conservation fuzzing.
- **[`docs/AUDIT_REPORT_RWA_VAULT.md`](docs/AUDIT_REPORT_RWA_VAULT.md)** — Full vulnerability advisory (`[C-01]` Share Inflation Theft, `[H-01]` Read-Only Oracle Reentrancy, `[H-02]` Cross-Chain/Cross-Epoch Merkle Replay).
- **[`src/VulnerableRwaVault.sol`](src/VulnerableRwaVault.sol)** — Vulnerable RWA vault target reproducing real-world DeFi accounting & callback flaws.
- **[`src/HardenedRwaVault.sol`](src/HardenedRwaVault.sol)** — Remediated institutional RWA vault featuring virtual share offsets, inline Yul `tload`/`tstore` `nonReadReentrant` view locks, `ERC-3643`-style investor compliance registry checks, and 256-bit bitmap-nullified Merkle payouts.
- **[`test/RwaVaultAuditPoC.t.sol`](test/RwaVaultAuditPoC.t.sol)** — Self-contained Foundry exploit & mitigation suite (`forge test -vvv`).
