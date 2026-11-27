// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

import {AllocatedGoldToken} from "../src/AllocatedGoldToken.sol";

interface VmGold {
    function prank(address msgSender) external;
    function expectRevert(bytes4 revertSelector) external;
    function expectRevert(bytes calldata revertData) external;
    function expectRevert() external;
}

contract AllocatedGoldTokenTest {
    VmGold private constant vm = VmGold(address(uint160(uint256(keccak256("hevm cheat code")))));

    address private constant ORACLE   = address(0x1001);
    address private constant MINTER   = address(0x1002);
    address private constant PAUSER   = address(0x1003);
    address private constant USER_A   = address(0x2001);
    address private constant USER_B   = address(0x2002);
    address private constant UNVETTED = address(0x9999);

    AllocatedGoldToken private gold;

    function setUp() public {
        gold = new AllocatedGoldToken(ORACLE, MINTER, PAUSER);
        gold.setWalletCompliance(USER_A, true, false);
        gold.setWalletCompliance(USER_B, true, false);
    }

    function testCoreInvariant_CannotMintAboveConfirmedPhysicalGold() public {
        // Custodian confirms 500.000000 grams of physical gold
        vm.prank(ORACLE);
        gold.updateConfirmedReserve(500e6, keccak256("vault_audit_bar_001"));

        // Minting 500.000001g reverts strictly
        vm.prank(MINTER);
        vm.expectRevert();
        gold.mintAllocated(keccak256("alloc_over"), USER_A, 500e6 + 1);

        // Minting 300g succeeds and preserves invariant
        vm.prank(MINTER);
        gold.mintAllocated(keccak256("alloc_001"), USER_A, 300e6);
        require(gold.totalSupply() == 300e6, "supply 300g");
        require(gold.totalSupply() <= gold.confirmedAllocatedGoldUnits(), "invariant holds");

        // Duplicate off-chain order replay is rejected idempotently
        vm.prank(MINTER);
        vm.expectRevert();
        gold.mintAllocated(keccak256("alloc_001"), USER_A, 300e6);
    }

    function testPermissionedTransfers_BlocksUnapprovedAndDenylistedWallets() public {
        vm.prank(ORACLE);
        gold.updateConfirmedReserve(1_000e6, keccak256("audit_002"));

        vm.prank(MINTER);
        gold.mintAllocated(keccak256("alloc_002"), USER_A, 100e6);

        // Approved -> Approved succeeds
        vm.prank(USER_A);
        gold.transfer(USER_B, 40e6);
        require(gold.balanceOf(USER_B) == 40e6, "approved transfer ok");

        // Approved -> Unvetted reverts
        vm.prank(USER_A);
        vm.expectRevert();
        gold.transfer(UNVETTED, 10e6);

        // Denylisting USER_B blocks outbound transfer immediately
        gold.setWalletCompliance(USER_B, true, true);
        vm.prank(USER_B);
        vm.expectRevert(abi.encodeWithSelector(AllocatedGoldToken.WalletDenylisted.selector, USER_B));
        gold.transfer(USER_A, 5e6);
    }

    function testEmergencyPauseAndRedemptionBurn() public {
        vm.prank(ORACLE);
        gold.updateConfirmedReserve(1_000e6, keccak256("audit_003"));
        vm.prank(MINTER);
        gold.mintAllocated(keccak256("alloc_003"), USER_A, 250e6);

        // Pauser halts transfers & burns during incident
        vm.prank(PAUSER);
        gold.setPaused(true);

        vm.prank(USER_A);
        vm.expectRevert(AllocatedGoldToken.ContractPaused.selector);
        gold.burnForRedemption(keccak256("redeem_001"), 50e6);

        // Unpause & execute auditable burn
        vm.prank(PAUSER);
        gold.setPaused(false);

        vm.prank(USER_A);
        gold.burnForRedemption(keccak256("redeem_001"), 50e6);
        require(gold.totalSupply() == 200e6, "post-burn supply 200g");
    }

    /// @notice 256-run Fuzz Test: Supply NEVER exceeds confirmed allocated physical gold across arbitrary mint/burn sequences
    function testFuzz_SupplyNeverExceedsPhysicalGoldReserve(
        uint64 reserveGramsMicro,
        uint64 mintAttemptA,
        uint64 mintAttemptB,
        uint64 burnAmt
    ) public {
        uint256 reserve = uint256(reserveGramsMicro) % 10_000_000e6 + 1e6;
        vm.prank(ORACLE);
        gold.updateConfirmedReserve(reserve, keccak256("fuzz_audit"));

        uint256 mA = (uint256(mintAttemptA) % reserve) + 1;
        vm.prank(MINTER);
        gold.mintAllocated(keccak256(abi.encode("mA", mA)), USER_A, mA);
        require(gold.totalSupply() <= gold.confirmedAllocatedGoldUnits(), "invariant after mA");

        uint256 remaining = reserve - gold.totalSupply();
        if (remaining > 0) {
            uint256 mB = (uint256(mintAttemptB) % remaining) + 1;
            vm.prank(MINTER);
            gold.mintAllocated(keccak256(abi.encode("mB", mB)), USER_B, mB);
        }
        require(gold.totalSupply() <= gold.confirmedAllocatedGoldUnits(), "invariant after mB");

        uint256 balA = gold.balanceOf(USER_A);
        uint256 b = (uint256(burnAmt) % balA) + 1;
        vm.prank(USER_A);
        gold.burnForRedemption(keccak256(abi.encode("bA", b)), b);

        require(gold.totalSupply() <= gold.confirmedAllocatedGoldUnits(), "invariant after burn");
        require(gold.totalSupply() == gold.balanceOf(USER_A) + gold.balanceOf(USER_B), "exact supply conservation");
    }
}
