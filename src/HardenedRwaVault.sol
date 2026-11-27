// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

import {IERC20Minimal} from "./VulnerableRwaVault.sol";

/// @title HardenedRwaVault — Institutional RWA Tokenized Vault & Domain-Separated Merkle Payroll
/// @author Mojtaba Ghadimi (@mojtabits)
/// @notice Remediates [C-01], [H-01], and [H-02] using:
///   1. Virtual share/asset offset (`VIRTUAL_SHARES = 1e3`, `VIRTUAL_ASSETS = 1`) defeating inflation attacks
///   2. EIP-1153 Cancun Transient Storage (`tload`/`tstore`) reentrancy + read-only view reentrancy guard
///   3. Double-hashed domain-separated Merkle leaves (`chainid`, `address(this)`, `epochId`, `index`, `account`, `amount`)
///      paired with gas-efficient 256-bit packed bitmap nullifiers and RWA compliance registry gating
contract HardenedRwaVault {
    error ReentrancyLocked();
    error ReadOnlyReentrancyLocked();
    error ZeroSharesOut();
    error UnauthorizedAccount(address account);
    error AlreadyClaimed(uint256 epochId, uint256 index);
    error InvalidMerkleProof();

    // keccak256("hardened.rwa.vault.reentrancy.slot")
    uint256 private constant _T_LOCK_SLOT = 0x51a94b8c3e1092df740a8f11e8b32917c42d9a01f66c8e4d123987ab45cd01ef;
    uint256 private constant _VIRTUAL_SHARES = 1_000;
    uint256 private constant _VIRTUAL_ASSETS = 1;

    IERC20Minimal public immutable asset;
    address public immutable admin;

    uint256 public totalShares;
    uint256 public accountedAssets;
    mapping(address => uint256) public sharesOf;
    mapping(address => bool) public isCompliantInvestor;

    mapping(uint256 => bytes32) public epochMerkleRoots;
    // epochId => wordIndex => 256-bit claimed bitmap
    mapping(uint256 => mapping(uint256 => uint256)) private _claimedBitMap;

    modifier nonReentrant() {
        assembly {
            if tload(_T_LOCK_SLOT) {
                mstore(0x00, 0xd78bce0c) // ReentrancyLocked() selector
                revert(0x1c, 0x04)
            }
            tstore(_T_LOCK_SLOT, 1)
        }
        _;
        assembly {
            tstore(_T_LOCK_SLOT, 0)
        }
    }

    modifier nonReadReentrant() {
        assembly {
            if tload(_T_LOCK_SLOT) {
                mstore(0x00, 0x6c4247b8) // ReadOnlyReentrancyLocked() selector
                revert(0x1c, 0x04)
            }
        }
        _;
    }

    constructor(IERC20Minimal _asset) {
        asset = _asset;
        admin = msg.sender;
        isCompliantInvestor[msg.sender] = true;
    }

    function setComplianceStatus(address investor, bool allowed) external {
        require(msg.sender == admin, "ONLY_ADMIN");
        isCompliantInvestor[investor] = allowed;
    }

    /// @notice Inflation-resistant & read-reentrancy-protected share price oracle
    function getSharePriceWad() external view nonReadReentrant returns (uint256) {
        return ((accountedAssets + _VIRTUAL_ASSETS) * 1e18) / (totalShares + _VIRTUAL_SHARES);
    }

    function previewDeposit(uint256 assets) public view returns (uint256) {
        return (assets * (totalShares + _VIRTUAL_SHARES)) / (accountedAssets + _VIRTUAL_ASSETS);
    }

    function previewRedeem(uint256 shares) public view returns (uint256) {
        return (shares * (accountedAssets + _VIRTUAL_ASSETS)) / (totalShares + _VIRTUAL_SHARES);
    }

    function deposit(uint256 assets) external nonReentrant returns (uint256 shares) {
        if (!isCompliantInvestor[msg.sender]) revert UnauthorizedAccount(msg.sender);
        shares = previewDeposit(assets);
        if (shares == 0) revert ZeroSharesOut();

        // Strict Checks-Effects-Interactions: update internal accounting (immune to direct ERC-20 donations!)
        totalShares += shares;
        sharesOf[msg.sender] += shares;
        accountedAssets += assets;

        require(asset.transferFrom(msg.sender, address(this), assets), "TRANSFER_FROM_FAILED");
    }

    function redeem(uint256 shares) external nonReentrant returns (uint256 assetsOut) {
        require(shares > 0 && sharesOf[msg.sender] >= shares, "INSUFFICIENT_SHARES");
        assetsOut = previewRedeem(shares);
        require(assetsOut > 0, "ZERO_ASSETS_OUT");

        // Strict CEI + EIP-1153 transient lock active throughout external token transfer
        sharesOf[msg.sender] -= shares;
        totalShares -= shares;
        accountedAssets -= assetsOut;

        require(asset.transfer(msg.sender, assetsOut), "TRANSFER_FAILED");
    }

    function setEpochRoot(uint256 epochId, bytes32 root, uint256 fundedAllocation) external nonReentrant {
        require(msg.sender == admin, "ONLY_ADMIN");
        epochMerkleRoots[epochId] = root;
        if (fundedAllocation > 0) {
            require(asset.transferFrom(msg.sender, address(this), fundedAllocation), "FUND_FAILED");
        }
    }

    function isClaimed(uint256 epochId, uint256 index) public view returns (bool) {
        uint256 wordIndex = index >> 8;
        uint256 bitIndex = index & 0xff;
        uint256 word = _claimedBitMap[epochId][wordIndex];
        uint256 mask = (uint256(1) << bitIndex);
        return (word & mask) == mask;
    }

    function claimPayout(
        uint256 epochId,
        uint256 index,
        address recipient,
        uint256 amount,
        bytes32[] calldata proof
    ) external nonReentrant {
        if (!isCompliantInvestor[recipient]) revert UnauthorizedAccount(recipient);
        if (isClaimed(epochId, index)) revert AlreadyClaimed(epochId, index);

        bytes32 root = epochMerkleRoots[epochId];
        require(root != bytes32(0), "EPOCH_NOT_ACTIVE");

        // Double-hashed domain-separated leaf prevents second-preimage & cross-chain/cross-vault/cross-epoch replay
        bytes32 leaf = computePayoutLeaf(epochId, index, recipient, amount);
        if (!_verifyProof(proof, root, leaf)) revert InvalidMerkleProof();

        // Mark claimed in packed 256-bit bitmap BEFORE external transfer
        _claimedBitMap[epochId][index >> 8] |= (uint256(1) << (index & 0xff));

        require(asset.transfer(recipient, amount), "PAYOUT_TRANSFER_FAILED");
    }

    function computePayoutLeaf(
        uint256 epochId,
        uint256 index,
        address recipient,
        uint256 amount
    ) public view returns (bytes32) {
        return keccak256(
            bytes.concat(keccak256(abi.encode(block.chainid, address(this), epochId, index, recipient, amount)))
        );
    }

    function _verifyProof(bytes32[] calldata proof, bytes32 root, bytes32 leaf) internal pure returns (bool) {
        bytes32 computed = leaf;
        for (uint256 i = 0; i < proof.length; ++i) {
            bytes32 p = proof[i];
            computed = computed <= p
                ? keccak256(abi.encodePacked(computed, p))
                : keccak256(abi.encodePacked(p, computed));
        }
        return computed == root;
    }
}
