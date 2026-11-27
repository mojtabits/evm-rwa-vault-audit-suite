// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

/// @title EncryptedDataAccessProtocol — User-Owned Financial Data Commitment & EIP-712 Access-Control Protocol
/// @author Mojtaba Ghadimi (@mojtabits)
/// @notice Hybrid on-chain/off-chain protocol for personal finance & portfolio applications where users retain
///         cryptographic ownership of encrypted off-chain state:
///   1. Zero Plaintext On-Chain: Stores only content-addressed ciphertext pointers (`ciphertextCidHash`),
///      domain-separated `statementMerkleRoot` commitments, and strictly monotonic `version` counters
///      (preventing multi-device relay rollback / stale-state replay).
///   2. Granular & Gasless Access Control: Supports scoped (`permissionsMask`), time-bounded (`expiresAt`)
///      data-sharing grants with wrapped DEK audit commitments (`wrappedDekHash`) via direct call or
///      EIP-712 typed signatures (`grantAccessBySig`) with EIP-2 `s`-malleability & nonce replay protection.
///   3. Instant & O(1) Emergency Revocation: Supports single-grantee `revokeAccess` and `O(1)` `rotateKeyEpoch`
///      to invalidate all outstanding DEK grants simultaneously upon device loss or key compromise.
///   4. Selective Merkle Verification: Allows authorized readers to verify individual financial statement leaves
///      against the owner's active `statementMerkleRoot` without exposing the rest of the encrypted vault.
contract EncryptedDataAccessProtocol {
    error StaleVaultVersion(uint64 currentVersion, uint64 providedVersion);
    error EmptyCommitment();
    error InvalidGrantee();
    error InvalidExpiry();
    error InvalidScope();
    error SignatureExpired(uint64 deadline);
    error InvalidSignature();
    error AccessDenied(address owner, address reader, uint64 requiredScope);

    event VaultCommitted(
        address indexed owner,
        uint64 indexed version,
        uint32 indexed keyEpoch,
        bytes32 ciphertextCidHash,
        bytes32 statementMerkleRoot
    );
    event AccessGranted(
        address indexed owner,
        address indexed grantee,
        uint32 indexed keyEpoch,
        uint64 permissionsMask,
        uint64 expiresAt,
        bytes32 wrappedDekHash
    );
    event AccessRevoked(address indexed owner, address indexed grantee, uint32 indexed keyEpoch);
    event KeyEpochRotated(address indexed owner, uint32 newKeyEpoch);

    uint64 public constant SCOPE_PORTFOLIO_SUMMARY = 1 << 0;
    uint64 public constant SCOPE_TRANSACTION_LEDGER = 1 << 1;
    uint64 public constant SCOPE_TAX_LOTS          = 1 << 2;
    uint64 public constant SCOPE_PNL_ANALYTICS     = 1 << 3;

    uint256 private constant SECP256K1N_HALF =
        0x7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF5D576E7357A4501DDFE92F46681B20A0;

    bytes32 private constant EIP712_DOMAIN_TYPEHASH = keccak256(
        "EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)"
    );
    bytes32 public constant ACCESS_GRANT_TYPEHASH = keccak256(
        "AccessGrant(address owner,address grantee,uint32 keyEpoch,uint64 permissionsMask,uint64 expiresAt,bytes32 wrappedDekHash,uint256 nonce,uint64 deadline)"
    );

    bytes32 private immutable _CACHED_DOMAIN_SEPARATOR;
    uint256 private immutable _CACHED_CHAIN_ID;

    struct VaultState {
        bytes32 ciphertextCidHash;
        bytes32 statementMerkleRoot;
        uint64 version;
        uint32 keyEpoch;
        uint64 updatedAt;
    }

    struct AccessGrant {
        uint64 permissionsMask;
        uint64 expiresAt;
        bytes32 wrappedDekHash;
        bool active;
    }

    mapping(address => VaultState) public vaults;
    mapping(address => uint256) public nonces;
    mapping(address => mapping(uint32 => mapping(address => AccessGrant))) public grants;

    constructor() {
        _CACHED_CHAIN_ID = block.chainid;
        _CACHED_DOMAIN_SEPARATOR = _buildDomainSeparator();
    }

    function DOMAIN_SEPARATOR() public view returns (bytes32) {
        return block.chainid == _CACHED_CHAIN_ID ? _CACHED_DOMAIN_SEPARATOR : _buildDomainSeparator();
    }

    /// @notice Commits a new encrypted financial vault snapshot; strictly enforces monotonic `nextVersion`
    function commitEncryptedVault(
        bytes32 ciphertextCidHash,
        bytes32 statementMerkleRoot,
        uint64 nextVersion
    ) external {
        if (ciphertextCidHash == bytes32(0) || statementMerkleRoot == bytes32(0)) revert EmptyCommitment();

        VaultState storage v = vaults[msg.sender];
        if (nextVersion <= v.version) revert StaleVaultVersion(v.version, nextVersion);

        if (v.keyEpoch == 0) {
            v.keyEpoch = 1;
        }
        v.ciphertextCidHash = ciphertextCidHash;
        v.statementMerkleRoot = statementMerkleRoot;
        v.version = nextVersion;
        v.updatedAt = uint64(block.timestamp);

        emit VaultCommitted(msg.sender, nextVersion, v.keyEpoch, ciphertextCidHash, statementMerkleRoot);
    }

    /// @notice Grants scoped, time-bounded access to an encrypted DEK for the caller's active `keyEpoch`
    function grantAccess(
        address grantee,
        uint64 permissionsMask,
        uint64 expiresAt,
        bytes32 wrappedDekHash
    ) external {
        _setGrant(msg.sender, grantee, permissionsMask, expiresAt, wrappedDekHash);
    }

    /// @notice Gasless EIP-712 delegated access grant submitted via encrypted sync relay
    function grantAccessBySig(
        address owner,
        address grantee,
        uint64 permissionsMask,
        uint64 expiresAt,
        bytes32 wrappedDekHash,
        uint64 deadline,
        uint8 v,
        bytes32 r,
        bytes32 s
    ) external {
        if (block.timestamp > deadline) revert SignatureExpired(deadline);
        if (uint256(s) > SECP256K1N_HALF || (v != 27 && v != 28)) revert InvalidSignature();

        uint32 epoch = vaults[owner].keyEpoch;
        if (epoch == 0) revert EmptyCommitment();

        uint256 nonce = nonces[owner]++;
        bytes32 structHash = keccak256(
            abi.encode(
                ACCESS_GRANT_TYPEHASH,
                owner,
                grantee,
                epoch,
                permissionsMask,
                expiresAt,
                wrappedDekHash,
                nonce,
                deadline
            )
        );
        bytes32 digest = keccak256(abi.encodePacked("\x19\x01", DOMAIN_SEPARATOR(), structHash));
        address signer = ecrecover(digest, v, r, s);
        if (signer == address(0) || signer != owner) revert InvalidSignature();

        _setGrant(owner, grantee, permissionsMask, expiresAt, wrappedDekHash);
    }

    /// @notice Immediately revokes a single grantee's access in the active `keyEpoch`
    function revokeAccess(address grantee) external {
        uint32 epoch = vaults[msg.sender].keyEpoch;
        delete grants[msg.sender][epoch][grantee];
        emit AccessRevoked(msg.sender, grantee, epoch);
    }

    /// @notice O(1) emergency key rotation: invalidates ALL existing grants in prior key epochs immediately
    function rotateKeyEpoch(
        bytes32 newCiphertextCidHash,
        bytes32 newStatementMerkleRoot,
        uint64 nextVersion
    ) external returns (uint32 newEpoch) {
        if (newCiphertextCidHash == bytes32(0) || newStatementMerkleRoot == bytes32(0)) revert EmptyCommitment();

        VaultState storage v = vaults[msg.sender];
        if (nextVersion <= v.version) revert StaleVaultVersion(v.version, nextVersion);

        newEpoch = v.keyEpoch + 1;
        v.keyEpoch = newEpoch;
        v.ciphertextCidHash = newCiphertextCidHash;
        v.statementMerkleRoot = newStatementMerkleRoot;
        v.version = nextVersion;
        v.updatedAt = uint64(block.timestamp);

        emit KeyEpochRotated(msg.sender, newEpoch);
        emit VaultCommitted(msg.sender, nextVersion, newEpoch, newCiphertextCidHash, newStatementMerkleRoot);
    }

    /// @notice Checks whether `reader` holds non-expired permission covering `requiredScope` in `owner`'s current epoch
    function hasActiveAccess(address owner, address reader, uint64 requiredScope) public view returns (bool) {
        if (owner == reader) return vaults[owner].version > 0;
        uint32 epoch = vaults[owner].keyEpoch;
        if (epoch == 0) return false;

        AccessGrant storage g = grants[owner][epoch][reader];
        if (!g.active || block.timestamp >= g.expiresAt) return false;
        return (g.permissionsMask & requiredScope) == requiredScope;
    }

    /// @notice Computes a double-hashed domain-separated leaf to prevent Merkle second-preimage collisions
    function computeStatementLeaf(
        address owner,
        uint64 version,
        uint64 scopeBit,
        bytes32 statementKey,
        bytes32 statementValueHash
    ) public pure returns (bytes32) {
        return keccak256(bytes.concat(keccak256(abi.encode(owner, version, scopeBit, statementKey, statementValueHash))));
    }

    /// @notice Verifies a selective financial statement disclosure for an authorized reader without exposing other records
    function verifySelectiveStatement(
        address owner,
        uint64 requiredScope,
        bytes32 statementKey,
        bytes32 statementValueHash,
        bytes32[] calldata merkleProof
    ) external view returns (bool) {
        if (!hasActiveAccess(owner, msg.sender, requiredScope)) {
            revert AccessDenied(owner, msg.sender, requiredScope);
        }

        VaultState storage v = vaults[owner];
        bytes32 computedHash = computeStatementLeaf(owner, v.version, requiredScope, statementKey, statementValueHash);
        uint256 len = merkleProof.length;
        for (uint256 i = 0; i < len; ++i) {
            bytes32 proofElement = merkleProof[i];
            computedHash = computedHash < proofElement
                ? keccak256(abi.encodePacked(computedHash, proofElement))
                : keccak256(abi.encodePacked(proofElement, computedHash));
        }
        return computedHash == v.statementMerkleRoot;
    }

    function _setGrant(
        address owner,
        address grantee,
        uint64 permissionsMask,
        uint64 expiresAt,
        bytes32 wrappedDekHash
    ) internal {
        if (grantee == address(0) || grantee == owner) revert InvalidGrantee();
        if (permissionsMask == 0) revert InvalidScope();
        if (expiresAt <= block.timestamp) revert InvalidExpiry();
        if (wrappedDekHash == bytes32(0)) revert EmptyCommitment();

        uint32 epoch = vaults[owner].keyEpoch;
        if (epoch == 0) revert EmptyCommitment();

        grants[owner][epoch][grantee] = AccessGrant({
            permissionsMask: permissionsMask,
            expiresAt: expiresAt,
            wrappedDekHash: wrappedDekHash,
            active: true
        });

        emit AccessGranted(owner, grantee, epoch, permissionsMask, expiresAt, wrappedDekHash);
    }

    function _buildDomainSeparator() private view returns (bytes32) {
        return keccak256(
            abi.encode(
                EIP712_DOMAIN_TYPEHASH,
                keccak256(bytes("EncryptedDataAccessProtocol")),
                keccak256(bytes("1")),
                block.chainid,
                address(this)
            )
        );
    }
}
