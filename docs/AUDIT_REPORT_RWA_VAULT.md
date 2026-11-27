# Security Audit Report — Tokenized RWA Yield & Merkle Dividend Vault

**Lead Auditor:** Mojtaba Ghadimi (`@mojtabits`)  
**Target Solidity Version:** `0.8.24` (`evm_version = "cancun"`)  
**Verification Framework:** Foundry (`forge test -vvv`, PoC Exploit & 256-Run Fuzz Suite)

---

## Executive Summary & Findings Matrix

| ID | Severity | Title | Status |
|---|---|---|---|
| **[C-01]** | **Critical** | ERC-4626 First-Depositor Inflation & Direct Donation Share Rounding Theft | **Fixed & Verified** (`testMitigation_C01_HardenedVaultDefeatsInflationAttack` + `testFuzz_NoValueExtractionViaRounding`) |
| **[H-01]** | **High** | Read-Only Reentrancy in `getSharePriceWad()` Oracle During Redemption Callback | **Fixed & Verified** (`EIP-1153` Yul `tload`/`tstore` `nonReadReentrant` Guard) |
| **[H-02]** | **High** | Unbound Merkle Leaf Domain & Missing Nullifier Enables Multi-Claim / Cross-Chain Replay | **Fixed & Verified** (Double-Hashed `(chainid, vault, epoch, index, recipient, amount)` Leaf + 256-Bit Packed Bitmap) |

---

## Detailed Findings

### [C-01] Critical: First-Depositor Share Inflation Steals Subsequent Depositor Principal

* **Root Cause:** `VulnerableRwaVault.deposit()` computes `shares = (assets * totalShares) / asset.balanceOf(address(this))` with zero virtual share offset while relying on raw `ERC20.balanceOf(address(this))`. An attacker seeds `1 wei` (`totalShares = 1`), front-runs a victim's `10,000 USDC` deposit with a direct `10,000 USDC` ERC-20 transfer, inflating the denominator to `10,000e6 + 1` so `(10_000e6 * 1) / (10_000e6 + 1)` truncates to **`0` shares** without reverting.
* **Impact:** Complete (`100%`) theft of victim principal (`testExploit_C01_FirstDepositorInflationStealsVictimFunds`).
* **Remediation (`HardenedRwaVault.sol`):** Introduced virtual shares/assets offset (`_VIRTUAL_SHARES = 1_000`, `_VIRTUAL_ASSETS = 1`), decoupled internal `accountedAssets` from unsolicited token donations, and enforced `if (shares == 0) revert ZeroSharesOut()`.

---

### [H-01] High: Read-Only Reentrancy Inflates `getSharePriceWad()` 2x During External Redemption

* **Root Cause:** `VulnerableRwaVault.redeem()` decrements `totalShares` *before* invoking `asset.transfer(msg.sender, assetsOut)` and updates `cachedManagedAssets` *after* the external call returns. When the underlying asset invokes a transfer callback (ERC-777, hookable RWA token, or native ETH/ERC-1363 path), external lending markets querying `getSharePriceWad()` observe the old `cachedManagedAssets` divided by the already-reduced `totalShares` (`2.0e18` instead of `1.0e18`).
* **Remediation (`HardenedRwaVault.sol`):** Applied strict Checks-Effects-Interactions (updating `sharesOf`, `totalShares`, and `accountedAssets` prior to `asset.transfer`) **and** enforced an **EIP-1153 Cancun Transient Storage (`tload` / `tstore`)** reentrancy lock shared across state-mutating entrypoints (`nonReentrant`) and external view price getters (`nonReadReentrant`).

---

### [H-02] High: Merkle Dividend / Payroll Proof Replay & Second-Preimage Exposure

* **Root Cause:** `VulnerableRwaVault.claimDividend()` hashes `keccak256(abi.encodePacked(msg.sender, amount))` (64-byte uncompressed payload matching internal Merkle node width, exposing second-preimage collisions) without recording per-epoch claim state or binding `block.chainid` and `address(this)`.
* **Remediation (`HardenedRwaVault.sol`):** Switched to double-hashed domain-separated leaves `keccak256(bytes.concat(keccak256(abi.encode(block.chainid, address(this), epochId, index, recipient, amount))))` backed by a gas-optimal 256-bit packed bitmap nullifier (`_claimedBitMap[epochId][index >> 8]`) and RWA investor compliance gating.
