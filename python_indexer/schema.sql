-- Multi-Tenant Tokenized Asset Compliance & On-Chain Attestation Registry Schema (PostgreSQL 16+)
-- Designed for deterministic off-chain regulatory filing ingestion, versioned taxonomy resolution,
-- and reorg-safe EVM event reconciliation.

CREATE TABLE IF NOT EXISTS tenants (
    tenant_id       UUID PRIMARY KEY,
    slug            TEXT NOT NULL UNIQUE,
    jurisdiction    TEXT NOT NULL,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS issuers (
    issuer_id       UUID PRIMARY KEY,
    tenant_id       UUID NOT NULL REFERENCES tenants(tenant_id),
    lei_code        CHAR(20) NOT NULL, -- ISO 17442 Legal Entity Identifier (GLEIF)
    legal_name      TEXT NOT NULL,
    kyi_status      TEXT NOT NULL CHECK (kyi_status IN ('PENDING', 'VERIFIED', 'SUSPENDED', 'REVOKED')),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (tenant_id, lei_code)
);

CREATE TABLE IF NOT EXISTS taxonomy_terms (
    taxonomy_version TEXT NOT NULL,
    term_code        TEXT NOT NULL,
    category         TEXT NOT NULL, -- e.g. 'MICA_ART_ASSET_CLASS', 'ERC3643_CLAIM_TOPIC'
    parent_code      TEXT,
    PRIMARY KEY (taxonomy_version, term_code)
);

CREATE TABLE IF NOT EXISTS compliance_attestations (
    attestation_id      UUID PRIMARY KEY,
    tenant_id           UUID NOT NULL REFERENCES tenants(tenant_id),
    issuer_id           UUID NOT NULL REFERENCES issuers(issuer_id),
    taxonomy_version    TEXT NOT NULL,
    asset_class_code    TEXT NOT NULL,
    ipfs_cid            TEXT NOT NULL,
    canonical_sha256    CHAR(64) NOT NULL,
    chain_id            BIGINT NOT NULL,
    registry_address    CHAR(42) NOT NULL,
    anchored_tx_hash    CHAR(66),
    anchored_log_index  INTEGER,
    anchored_block_num  BIGINT,
    anchored_block_hash CHAR(66),
    status              TEXT NOT NULL CHECK (status IN ('STAGED', 'ANCHORED', 'REORG_ORPHANED', 'REVOKED')),
    created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    FOREIGN KEY (taxonomy_version, asset_class_code)
        REFERENCES taxonomy_terms(taxonomy_version, term_code),
    UNIQUE (chain_id, anchored_tx_hash, anchored_log_index)
);

CREATE INDEX IF NOT EXISTS idx_attestations_tenant_issuer
    ON compliance_attestations (tenant_id, issuer_id, status);

CREATE INDEX IF NOT EXISTS idx_attestations_chain_block
    ON compliance_attestations (chain_id, anchored_block_num DESC);

CREATE TABLE IF NOT EXISTS rpc_ingestion_checkpoints (
    chain_id            BIGINT PRIMARY KEY,
    last_finalized_block BIGINT NOT NULL,
    last_block_hash     CHAR(66) NOT NULL,
    updated_at          TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
