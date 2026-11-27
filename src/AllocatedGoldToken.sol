// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

/// @title AllocatedGoldToken — Permissioned Proof-of-Reserve Gold-Backed ERC-20 (1 Token = 1g Gold, 6 Decimals)
/// @author Mojtaba Ghadimi (@mojtabits)
/// @notice Reference EVM Base smart contract enforcing strict physical bullion reserve invariants:
///   - Core Invariant: `totalSupply <= confirmedAllocatedGoldUnits` at EVERY state transition.
///   - Role-separated governance (`ADMIN_ROLE`, `CUSTODIAN_ORACLE_ROLE`, `TREASURY_MINTER_ROLE`, `PAUSER_ROLE`).
///   - Permissioned compliance transfers: only approved (`allowlisted` && `!denylisted`) wallets may send/receive.
///   - Idempotent minting & redemption burns keyed by off-chain reserve ledger `allocationId` / `redemptionId`
///     for deterministic reconciliation between bullion vault custody and on-chain Base events.
contract AllocatedGoldToken {
    error UnauthorizedRole();
    error ContractPaused();
    error WalletNotApproved(address account);
    error WalletDenylisted(address account);
    error ReserveInvariantExceeded(uint256 requestedNewSupply, uint256 confirmedReserve);
    error DuplicateLedgerOperation(bytes32 ledgerRefId);
    error InsufficientBalance();
    error InsufficientAllowance();
    error ZeroAmount();

    event Transfer(address indexed from, address indexed to, uint256 value);
    event Approval(address indexed owner, address indexed spender, uint256 value);
    event ReserveAttestationUpdated(
        uint256 previousAllocatedUnits,
        uint256 newAllocatedUnits,
        bytes32 indexed auditReportHash,
        uint64 timestamp
    );
    event GoldMinted(bytes32 indexed allocationRefId, address indexed to, uint256 amount, uint256 totalSupplyAfter);
    event GoldRedeemedBurn(bytes32 indexed redemptionRefId, address indexed from, uint256 amount, uint256 totalSupplyAfter);
    event WalletApprovalChanged(address indexed wallet, bool allowlisted, bool denylisted);
    event EmergencyPauseChanged(bool paused, address indexed triggeredBy);

    string public constant name = "Allocated Physical Gold Token";
    string public constant symbol = "XAUg";
    uint8 public constant decimals = 6; // 1e6 units == 1.000000 gram of allocated physical gold

    address public admin;
    address public custodianOracle;
    address public treasuryMinter;
    address public pauser;
    bool public paused;

    uint256 public totalSupply;
    uint256 public confirmedAllocatedGoldUnits;
    bytes32 public latestCustodyAuditHash;
    uint64  public latestCustodyTimestamp;

    mapping(address => uint256) public balanceOf;
    mapping(address => mapping(address => uint256)) public allowance;

    mapping(address => bool) public isAllowlisted;
    mapping(address => bool) public isDenylisted;
    mapping(bytes32 => bool) public processedLedgerRef;

    modifier whenNotPaused() {
        if (paused) revert ContractPaused();
        _;
    }

    constructor(address _custodianOracle, address _treasuryMinter, address _pauser) {
        admin = msg.sender;
        custodianOracle = _custodianOracle;
        treasuryMinter = _treasuryMinter;
        pauser = _pauser;
        isAllowlisted[msg.sender] = true;
        isAllowlisted[_treasuryMinter] = true;
    }

    function setWalletCompliance(address wallet, bool allowlisted, bool denylisted) external {
        if (msg.sender != admin) revert UnauthorizedRole();
        isAllowlisted[wallet] = allowlisted;
        isDenylisted[wallet] = denylisted;
        emit WalletApprovalChanged(wallet, allowlisted, denylisted);
    }

    function setPaused(bool _paused) external {
        if (msg.sender != pauser && msg.sender != admin) revert UnauthorizedRole();
        paused = _paused;
        emit EmergencyPauseChanged(_paused, msg.sender);
    }

    /// @notice Updates confirmed physical gold custody backing; cannot drop below circulating `totalSupply`
    function updateConfirmedReserve(uint256 newAllocatedUnits, bytes32 auditReportHash) external {
        if (msg.sender != custodianOracle) revert UnauthorizedRole();
        if (newAllocatedUnits < totalSupply) {
            revert ReserveInvariantExceeded(totalSupply, newAllocatedUnits);
        }
        uint256 prev = confirmedAllocatedGoldUnits;
        confirmedAllocatedGoldUnits = newAllocatedUnits;
        latestCustodyAuditHash = auditReportHash;
        latestCustodyTimestamp = uint64(block.timestamp);
        emit ReserveAttestationUpdated(prev, newAllocatedUnits, auditReportHash, uint64(block.timestamp));
    }

    /// @notice Idempotent reserve-gated mint: strictly enforces `totalSupply + amount <= confirmedAllocatedGoldUnits`
    function mintAllocated(bytes32 allocationRefId, address to, uint256 amount) external whenNotPaused {
        if (msg.sender != treasuryMinter) revert UnauthorizedRole();
        if (amount == 0) revert ZeroAmount();
        if (processedLedgerRef[allocationRefId]) revert DuplicateLedgerOperation(allocationRefId);
        _requireApprovedWallet(to);

        uint256 nextSupply = totalSupply + amount;
        if (nextSupply > confirmedAllocatedGoldUnits) {
            revert ReserveInvariantExceeded(nextSupply, confirmedAllocatedGoldUnits);
        }

        processedLedgerRef[allocationRefId] = true;
        totalSupply = nextSupply;
        balanceOf[to] += amount;

        emit Transfer(address(0), to, amount);
        emit GoldMinted(allocationRefId, to, amount, nextSupply);
    }

    /// @notice Idempotent physical redemption / sell-order burn emitting auditable off-chain reconciliation ref
    function burnForRedemption(bytes32 redemptionRefId, uint256 amount) external whenNotPaused {
        if (amount == 0) revert ZeroAmount();
        if (processedLedgerRef[redemptionRefId]) revert DuplicateLedgerOperation(redemptionRefId);
        _requireApprovedWallet(msg.sender);

        uint256 bal = balanceOf[msg.sender];
        if (bal < amount) revert InsufficientBalance();

        processedLedgerRef[redemptionRefId] = true;
        unchecked {
            balanceOf[msg.sender] = bal - amount;
            totalSupply -= amount;
        }

        emit Transfer(msg.sender, address(0), amount);
        emit GoldRedeemedBurn(redemptionRefId, msg.sender, amount, totalSupply);
    }

    function approve(address spender, uint256 amount) external whenNotPaused returns (bool) {
        allowance[msg.sender][spender] = amount;
        emit Approval(msg.sender, spender, amount);
        return true;
    }

    function transfer(address to, uint256 amount) external whenNotPaused returns (bool) {
        _transferApproved(msg.sender, to, amount);
        return true;
    }

    function transferFrom(address from, address to, uint256 amount) external whenNotPaused returns (bool) {
        uint256 cur = allowance[from][msg.sender];
        if (cur != type(uint256).max) {
            if (cur < amount) revert InsufficientAllowance();
            unchecked {
                allowance[from][msg.sender] = cur - amount;
            }
        }
        _transferApproved(from, to, amount);
        return true;
    }

    function _transferApproved(address from, address to, uint256 amount) internal {
        _requireApprovedWallet(from);
        _requireApprovedWallet(to);
        uint256 bal = balanceOf[from];
        if (bal < amount) revert InsufficientBalance();
        unchecked {
            balanceOf[from] = bal - amount;
            balanceOf[to] += amount;
        }
        emit Transfer(from, to, amount);
    }

    function _requireApprovedWallet(address account) internal view {
        if (isDenylisted[account]) revert WalletDenylisted(account);
        if (!isAllowlisted[account]) revert WalletNotApproved(account);
    }
}
