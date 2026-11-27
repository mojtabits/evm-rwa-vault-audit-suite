#!/usr/bin/env python3
"""
Multi-Source RWA Compliance Ingestion & Reorg-Safe On-Chain Attestation Reconciler
Author: Mojtaba Ghadimi (@mojtabits)

Normalizes heterogeneous off-chain issuer compliance disclosures (GLEIF LEI records,
custodian reserve reports, and IPFS metadata manifests), validates versioned regulatory
taxonomy references, computes deterministic canonical hashes, and reconciles them against
on-chain EVM registry events with idempotent `(chain_id, tx_hash, log_index)` deduplication
and block-reorg rollback handling.
"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Set, Tuple

LEI_REGEX = re.compile(r"^[A-Z0-9]{18}[0-9]{2}$")
EVM_ADDR_REGEX = re.compile(r"^0x[a-fA-F0-9]{40}$")
BYTES32_HEX_REGEX = re.compile(r"^0x[a-fA-F0-9]{64}$")


class ValidationError(ValueError):
    """Raised when an ingested compliance payload violates schema or taxonomy rules."""


def verify_iso17442_lei_checksum(lei: str) -> bool:
    """Validates ISO 17442 20-character Legal Entity Identifier (MOD 97-10 / ISO 7064)."""
    lei = lei.strip().upper()
    if not LEI_REGEX.match(lei):
        return False
    numeric_chars = []
    for ch in lei:
        if ch.isdigit():
            numeric_chars.append(ch)
        else:
            numeric_chars.append(str(ord(ch) - ord("A") + 10))
    return int("".join(numeric_chars)) % 97 == 1


def compute_iso17442_lei(prefix18: str) -> str:
    """Computes valid 2-digit MOD 97-10 check digits for an 18-char alphanumeric LEI prefix."""
    p = prefix18.strip().upper()
    if len(p) != 18 or not p.isalnum():
        raise ValueError("LEI prefix must be 18 alphanumeric characters")
    digits = "".join(ch if ch.isdigit() else str(ord(ch) - ord("A") + 10) for ch in (p + "00"))
    check = 98 - (int(digits) % 97)
    return f"{p}{check:02d}"


def canonical_json_sha256(document: Dict[str, Any]) -> str:
    """Produces a deterministic 0x-prefixed SHA-256 digest over RFC-8785-style sorted JSON."""
    serialized = json.dumps(document, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return "0x" + hashlib.sha256(serialized).hexdigest()


@dataclass(frozen=True)
class TaxonomyVocabulary:
    version: str
    allowed_terms: Dict[str, str]  # term_code -> category

    def assert_valid_term(self, term_code: str, expected_category: str) -> None:
        cat = self.allowed_terms.get(term_code)
        if cat is None:
            raise ValidationError(f"Unknown taxonomy term '{term_code}' in vocabulary {self.version}")
        if cat != expected_category:
            raise ValidationError(f"Term '{term_code}' has category '{cat}', expected '{expected_category}'")


@dataclass
class NormalizedAttestation:
    tenant_id: str
    issuer_lei: str
    taxonomy_version: str
    asset_class_code: str
    ipfs_cid: str
    reserve_units: int
    report_digest_hex: str
    chain_id: int
    registry_address: str
    status: str = "STAGED"
    anchored_block_num: Optional[int] = None
    anchored_block_hash: Optional[str] = None
    anchored_tx_hash: Optional[str] = None
    anchored_log_index: Optional[int] = None


@dataclass
class OnChainAttestationEvent:
    chain_id: int
    block_number: int
    block_hash: str
    parent_hash: str
    tx_hash: str
    log_index: int
    registry_address: str
    new_allocated_units: int
    audit_report_hash: str  # bytes32 hex emitted by AllocatedGoldToken.ReserveAttestationUpdated


class ComplianceReconciliationEngine:
    """Idempotent ETL & EVM event reconciliation state machine with reorg rollback."""

    def __init__(self, vocabulary: TaxonomyVocabulary) -> None:
        self.vocabulary = vocabulary
        self.staged_by_digest: Dict[str, NormalizedAttestation] = {}
        self.processed_log_keys: Set[Tuple[int, str, int]] = set()
        self.canonical_blocks: Dict[Tuple[int, int], str] = {}  # (chain_id, block_num) -> block_hash
        self.dead_letter_queue: List[Dict[str, Any]] = []

    def ingest_issuer_disclosure(self, raw_payload: Dict[str, Any]) -> NormalizedAttestation:
        try:
            lei = str(raw_payload.get("issuerLei", "")).strip().upper()
            if not verify_iso17442_lei_checksum(lei):
                raise ValidationError(f"Invalid ISO-17442 LEI checksum: {lei}")

            tax_ver = str(raw_payload.get("taxonomyVersion", ""))
            if tax_ver != self.vocabulary.version:
                raise ValidationError(f"Unsupported taxonomy version: {tax_ver}")

            asset_code = str(raw_payload.get("assetClassCode", ""))
            self.vocabulary.assert_valid_term(asset_code, "ASSET_CLASS")

            reg_addr = str(raw_payload.get("registryAddress", ""))
            if not EVM_ADDR_REGEX.match(reg_addr):
                raise ValidationError(f"Invalid EVM registry address: {reg_addr}")

            ipfs_cid = str(raw_payload.get("ipfsCid", "")).strip()
            if len(ipfs_cid) < 16:
                raise ValidationError("Missing or malformed IPFS CID")

            reserve_units = int(raw_payload["confirmedReserveUnits"])
            if reserve_units < 0:
                raise ValidationError("confirmedReserveUnits cannot be negative")

            chain_id = int(raw_payload["chainId"])

            canonical_doc = {
                "assetClassCode": asset_code,
                "chainId": chain_id,
                "confirmedReserveUnits": reserve_units,
                "ipfsCid": ipfs_cid,
                "issuerLei": lei,
                "registryAddress": reg_addr.lower(),
                "taxonomyVersion": tax_ver,
            }
            digest = canonical_json_sha256(canonical_doc)

            record = NormalizedAttestation(
                tenant_id=str(raw_payload["tenantId"]),
                issuer_lei=lei,
                taxonomy_version=tax_ver,
                asset_class_code=asset_code,
                ipfs_cid=ipfs_cid,
                reserve_units=reserve_units,
                report_digest_hex=digest,
                chain_id=chain_id,
                registry_address=reg_addr.lower(),
            )
            self.staged_by_digest[digest] = record
            return record
        except Exception as exc:
            self.dead_letter_queue.append({"payload": raw_payload, "error": str(exc)})
            raise

    def process_onchain_event(self, ev: OnChainAttestationEvent) -> str:
        """Reconciles an on-chain attestation event idempotently and handles L1/L2 shallow reorgs."""
        if not BYTES32_HEX_REGEX.match(ev.audit_report_hash):
            raise ValidationError("Invalid bytes32 audit_report_hash")

        # Detect shallow chain reorganization if parent_hash mismatches prior canonical block
        prev_hash = self.canonical_blocks.get((ev.chain_id, ev.block_number - 1))
        if prev_hash is not None and prev_hash != ev.parent_hash:
            self._rollback_from_block(ev.chain_id, ev.block_number - 1)

        log_key = (ev.chain_id, ev.tx_hash.lower(), ev.log_index)
        if log_key in self.processed_log_keys:
            return "DUPLICATE_IGNORED"

        self.canonical_blocks[(ev.chain_id, ev.block_number)] = ev.block_hash
        self.processed_log_keys.add(log_key)

        att = self.staged_by_digest.get(ev.audit_report_hash.lower())
        if att is None:
            return "UNMATCHED_ONCHAIN_HASH"

        if (
            att.chain_id != ev.chain_id
            or att.registry_address != ev.registry_address.lower()
            or att.reserve_units != ev.new_allocated_units
        ):
            self.dead_letter_queue.append({"event": ev.__dict__, "error": "RESERVE_OR_CONTRACT_MISMATCH"})
            return "MISMATCH_QUARANTINED"

        att.status = "ANCHORED"
        att.anchored_block_num = ev.block_number
        att.anchored_block_hash = ev.block_hash
        att.anchored_tx_hash = ev.tx_hash.lower()
        att.anchored_log_index = ev.log_index
        return "ANCHORED"

    def _rollback_from_block(self, chain_id: int, fork_block_num: int) -> None:
        to_remove = [k for k in self.canonical_blocks if k[0] == chain_id and k[1] >= fork_block_num]
        for k in to_remove:
            del self.canonical_blocks[k]

        for att in self.staged_by_digest.values():
            if (
                att.chain_id == chain_id
                and att.anchored_block_num is not None
                and att.anchored_block_num >= fork_block_num
            ):
                if att.anchored_tx_hash is not None and att.anchored_log_index is not None:
                    self.processed_log_keys.discard((chain_id, att.anchored_tx_hash, att.anchored_log_index))
                att.status = "REORG_ORPHANED"
                att.anchored_block_num = None
                att.anchored_block_hash = None
                att.anchored_tx_hash = None
                att.anchored_log_index = None
