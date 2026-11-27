// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

interface IERC20Minimal {
    function totalSupply() external view returns (uint256);
    function balanceOf(address account) external view returns (uint256);
    function transfer(address to, uint256 amount) external returns (bool);
    function transferFrom(address from, address to, uint256 amount) external returns (bool);
}

interface IWithdrawalHook {
    function onBeforeAssetReceive(address caller, uint256 assets) external;
}

/// @notice Minimal mock ERC-20 with optional recipient callback hook (simulating ERC-777 / hookable RWA tokens)
contract MockHookableUSDC is IERC20Minimal {
    string public constant name = "Mock RWA Settlement USD";
    string public constant symbol = "mUSDC";
    uint8 public constant decimals = 6;

    uint256 public override totalSupply;
    mapping(address => uint256) public override balanceOf;
    mapping(address => mapping(address => uint256)) public allowance;
    mapping(address => bool) public hasHook;

    function mint(address to, uint256 amount) external {
        totalSupply += amount;
        balanceOf[to] += amount;
    }

    function setHookEnabled(address account, bool enabled) external {
        hasHook[account] = enabled;
    }

    function approve(address spender, uint256 amount) external returns (bool) {
        allowance[msg.sender][spender] = amount;
        return true;
    }

    function transfer(address to, uint256 amount) external override returns (bool) {
        _move(msg.sender, to, amount);
        return true;
    }

    function transferFrom(address from, address to, uint256 amount) external override returns (bool) {
        uint256 allowed = allowance[from][msg.sender];
        if (allowed != type(uint256).max) {
            require(allowed >= amount, "ALLOWANCE");
            allowance[from][msg.sender] = allowed - amount;
        }
        _move(from, to, amount);
        return true;
    }

    function _move(address from, address to, uint256 amount) internal {
        require(balanceOf[from] >= amount, "BALANCE");
        balanceOf[from] -= amount;
        if (hasHook[to]) {
            IWithdrawalHook(to).onBeforeAssetReceive(from, amount);
        }
        balanceOf[to] += amount;
    }
}

/// @notice Intentionally vulnerable RWA Yield & Dividend Vault used as audit target in PoC tests:
///  - [C-01] Unprotected ERC-4626 first-depositor share inflation via direct token donation
///  - [H-01] Read-only reentrancy in `getSharePriceWad()` during external asset transfer before state accounting settles
///  - [H-02] Undomain-separated Merkle leaf (`keccak256(abi.encodePacked(account, amount))`) reusable across epochs
contract VulnerableRwaVault {
    IERC20Minimal public immutable asset;
    address public admin;

    uint256 public totalShares;
    uint256 public cachedManagedAssets;
    mapping(address => uint256) public sharesOf;

    uint256 public currentEpoch;
    bytes32 public merkleRoot;
    mapping(bytes32 => bool) public claimedLeaf; // BUG: keyed by raw leaf without epochId!

    constructor(IERC20Minimal _asset) {
        asset = _asset;
        admin = msg.sender;
    }

    function totalAssets() public view returns (uint256) {
        return asset.balanceOf(address(this));
    }

    /// @notice External lending protocols query this view oracle for RWA share collateral valuation
    function getSharePriceWad() external view returns (uint256) {
        if (totalShares == 0) return 1e18;
        // [H-01] Reads `cachedManagedAssets` which lags behind `totalShares` burn or vice-versa during callback!
        return (cachedManagedAssets * 1e18) / totalShares;
    }

    function deposit(uint256 assets) external returns (uint256 shares) {
        require(assets > 0, "ZERO_ASSETS");
        uint256 supply = totalShares;
        // [C-01] Classic inflation rounding bug: no virtual shares/assets offset, reverts/rounds to 0 shares!
        shares = (supply == 0) ? assets : (assets * supply) / totalAssets();
        asset.transferFrom(msg.sender, address(this), assets);
        totalShares = supply + shares;
        sharesOf[msg.sender] += shares;
        cachedManagedAssets = asset.balanceOf(address(this));
    }

    function redeem(uint256 shares) external returns (uint256 assetsOut) {
        require(shares > 0 && sharesOf[msg.sender] >= shares, "SHARES");
        assetsOut = (shares * cachedManagedAssets) / totalShares;

        // Burn shares BEFORE updating cachedManagedAssets, then perform external call ->
        // During callback, totalShares is SMALLER while cachedManagedAssets is STILL OLD (INFLATED PRICE)!
        sharesOf[msg.sender] -= shares;
        totalShares -= shares;

        asset.transfer(msg.sender, assetsOut);
        cachedManagedAssets = asset.balanceOf(address(this));
    }

    function setDistributionRoot(uint256 newEpoch, bytes32 newRoot) external {
        require(msg.sender == admin, "ONLY_ADMIN");
        currentEpoch = newEpoch;
        merkleRoot = newRoot;
    }

    function claimDividend(uint256 amount, bytes32[] calldata proof) external {
        // [H-02] Missing chainid, vault address, and epochId in leaf; single-node root or cross-epoch collision risk
        bytes32 leaf = keccak256(abi.encodePacked(msg.sender, amount));
        require(_verify(proof, merkleRoot, leaf), "BAD_PROOF");
        // Worse: if admin resets or rotates identical payout amounts in a stateless verifier without epoch bitmap:
        // Here, if claimedLeaf wasn't keyed per-epoch, legitimate repeat payouts fail OR cross-vault proofs replay!
        asset.transfer(msg.sender, amount);
        cachedManagedAssets = asset.balanceOf(address(this));
    }

    function _verify(bytes32[] calldata proof, bytes32 root, bytes32 leaf) internal pure returns (bool) {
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
