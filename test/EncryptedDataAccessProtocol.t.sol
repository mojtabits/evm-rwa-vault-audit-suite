// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

import {EncryptedDataAccessProtocol} from "../src/EncryptedDataAccessProtocol.sol";

interface VmData {
    function prank(address msgSender) external;
    function warp(uint256 newTimestamp) external;
    function addr(uint256 privateKey) external pure returns (address keyAddr);
    function sign(uint256 privateKey, bytes32 digest) external pure returns (uint8 v, bytes32 r, bytes32 s);
    function expectRevert(bytes4 revertSelector) external;
    function expectRevert(bytes calldata revertData) external;
    function expectRevert() external;
}

contract EncryptedDataAccessProtocolTest {
    VmData private constant vm = VmData(address(uint160(uint256(keccak256("hevm cheat code")))));

    uint256 private constant OWNER_PK = 0xA11CE;
    address private owner;
    address private constant TAX_AUDITOR  = address(0xBEEF01);
    address private constant ANALYTICS_UI = address(0xBEEF02);
    address private constant STRANGER     = address(0xDEAD99);

    EncryptedDataAccessProtocol private proto;

    function setUp() public {
        vm.warp(1_730_000_000);
        owner = vm.addr(OWNER_PK);
        proto = new EncryptedDataAccessProtocol();
    }

    function testMonotonicVaultCommitAndSelectiveMerkleDisclosure() public {
        uint64 scopeSummary = proto.SCOPE_PORTFOLIO_SUMMARY();
        uint64 scopeTax     = proto.SCOPE_TAX_LOTS();

        bytes32 leafSummary = proto.computeStatementLeaf(
            owner, 1, scopeSummary, keccak256("net_worth_usd_bucket"), keccak256("tier_verified_100k_plus")
        );
        bytes32 leafTax = proto.computeStatementLeaf(
            owner, 1, scopeTax, keccak256("fy2026_realized_gains"), keccak256("encrypted_tax_summary_v1")
        );
        bytes32 root = leafSummary < leafTax
            ? keccak256(abi.encodePacked(leafSummary, leafTax))
            : keccak256(abi.encodePacked(leafTax, leafSummary));

        vm.prank(owner);
        proto.commitEncryptedVault(keccak256("ipfs://bafybeig_encrypted_vault_v1"), root, 1);

        // Stale / rollback version from an out-of-sync device must revert
        vm.prank(owner);
        vm.expectRevert(abi.encodeWithSelector(EncryptedDataAccessProtocol.StaleVaultVersion.selector, uint64(1), uint64(1)));
        proto.commitEncryptedVault(keccak256("ipfs://stale_relay_frame"), root, 1);

        // Grant ONLY tax-lot scope to TAX_AUDITOR for 1 hour
        uint64 expiry = uint64(block.timestamp + 3600);
        vm.prank(owner);
        proto.grantAccess(TAX_AUDITOR, scopeTax, expiry, keccak256("x25519_wrapped_dek_tax"));

        // TAX_AUDITOR can verify the tax leaf without seeing raw portfolio records
        bytes32[] memory proof = new bytes32[](1);
        proof[0] = leafSummary;
        vm.prank(TAX_AUDITOR);
        bool ok = proto.verifySelectiveStatement(
            owner, scopeTax, keccak256("fy2026_realized_gains"), keccak256("encrypted_tax_summary_v1"), proof
        );
        require(ok, "selective merkle proof valid");

        // TAX_AUDITOR cannot verify out-of-scope portfolio summary
        bytes32[] memory proofSummary = new bytes32[](1);
        proofSummary[0] = leafTax;
        vm.prank(TAX_AUDITOR);
        vm.expectRevert(
            abi.encodeWithSelector(EncryptedDataAccessProtocol.AccessDenied.selector, owner, TAX_AUDITOR, scopeSummary)
        );
        proto.verifySelectiveStatement(
            owner, scopeSummary, keccak256("net_worth_usd_bucket"), keccak256("tier_verified_100k_plus"), proofSummary
        );

        // Automatic expiry revokes access without requiring an on-chain tx
        vm.warp(expiry + 1);
        require(!proto.hasActiveAccess(owner, TAX_AUDITOR, scopeTax), "expired grant inactive");
    }

    function testEip712DelegatedGrantReplayAndEpochRotation() public {
        vm.prank(owner);
        proto.commitEncryptedVault(keccak256("cid_v1"), keccak256("root_v1"), 1);

        uint64 scope = proto.SCOPE_PORTFOLIO_SUMMARY() | proto.SCOPE_PNL_ANALYTICS();
        uint64 expiresAt = uint64(block.timestamp + 7200);
        uint64 deadline  = uint64(block.timestamp + 600);
        bytes32 wrappedDek = keccak256("wrapped_dek_analytics_device");

        bytes32 structHash = keccak256(
            abi.encode(
                proto.ACCESS_GRANT_TYPEHASH(),
                owner,
                ANALYTICS_UI,
                uint32(1),
                scope,
                expiresAt,
                wrappedDek,
                uint256(0),
                deadline
            )
        );
        bytes32 digest = keccak256(abi.encodePacked("\x19\x01", proto.DOMAIN_SEPARATOR(), structHash));
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(OWNER_PK, digest);

        // Relay submits gasless signature on behalf of owner
        vm.prank(STRANGER);
        proto.grantAccessBySig(owner, ANALYTICS_UI, scope, expiresAt, wrappedDek, deadline, v, r, s);
        require(proto.hasActiveAccess(owner, ANALYTICS_UI, proto.SCOPE_PNL_ANALYTICS()), "sig grant active");

        // Replaying the exact same signature reverts due to monotonic nonce increment
        vm.prank(STRANGER);
        vm.expectRevert(EncryptedDataAccessProtocol.InvalidSignature.selector);
        proto.grantAccessBySig(owner, ANALYTICS_UI, scope, expiresAt, wrappedDek, deadline, v, r, s);

        // Emergency O(1) key-epoch rotation invalidates ALL prior epoch grants immediately
        vm.prank(owner);
        uint32 newEpoch = proto.rotateKeyEpoch(keccak256("cid_v2_rekeyed"), keccak256("root_v2"), 2);
        require(newEpoch == 2, "epoch rotated to 2");
        require(!proto.hasActiveAccess(owner, ANALYTICS_UI, proto.SCOPE_PNL_ANALYTICS()), "old epoch invalidated");
    }

    /// @notice 256-run Fuzz Test: Monotonic version transitions, scope bitmask isolation, and epoch revocation invariants
    function testFuzz_ScopeIsolationAndEpochRevocation(
        uint32 vDelta1,
        uint32 vDelta2,
        uint64 grantedMaskRaw,
        uint64 queriedMaskRaw,
        uint32 ttlSeconds
    ) public {
        uint64 v1 = uint64(vDelta1 % 1_000_000) + 1;
        uint64 v2 = v1 + uint64(vDelta2 % 1_000_000) + 1;
        uint64 grantedMask = (grantedMaskRaw % 15) + 1; // non-zero 4-bit scope mask
        uint64 queriedMask = (queriedMaskRaw % 15) + 1;
        uint64 expiresAt = uint64(block.timestamp) + uint64(ttlSeconds % 86_400) + 1;

        vm.prank(owner);
        proto.commitEncryptedVault(keccak256(abi.encode("cid", v1)), keccak256(abi.encode("root", v1)), v1);

        vm.prank(owner);
        proto.grantAccess(ANALYTICS_UI, grantedMask, expiresAt, keccak256(abi.encode("dek", grantedMask)));

        bool expected = (grantedMask & queriedMask) == queriedMask;
        require(proto.hasActiveAccess(owner, ANALYTICS_UI, queriedMask) == expected, "bitmask scope exact match");
        require(!proto.hasActiveAccess(owner, STRANGER, queriedMask), "ungranted stranger denied");

        // After epoch rotation, previous epoch grant MUST be inactive for every scope
        vm.prank(owner);
        proto.rotateKeyEpoch(keccak256(abi.encode("cid", v2)), keccak256(abi.encode("root", v2)), v2);
        require(!proto.hasActiveAccess(owner, ANALYTICS_UI, queriedMask), "epoch rotation revokes all");
    }
}
