import unittest
from python_indexer.rwa_attestation_etl import (
    ComplianceReconciliationEngine,
    OnChainAttestationEvent,
    TaxonomyVocabulary,
    ValidationError,
    compute_iso17442_lei,
    verify_iso17442_lei_checksum,
)


class TestRwaComplianceEtl(unittest.TestCase):
    def setUp(self) -> None:
        self.vocab = TaxonomyVocabulary(
            version="bluprynt-rwa-v2026.1",
            allowed_terms={
                "MICA_ART_COMMODITY_GOLD": "ASSET_CLASS",
                "ERC3643_TREASURY_FUND": "ASSET_CLASS",
                "KYI_ISSUER_VERIFIED": "CLAIM_TOPIC",
            },
        )
        self.engine = ComplianceReconciliationEngine(self.vocab)
        self.valid_lei = compute_iso17442_lei("5493001KJTIIGC8Y1R")
        self.registry = "0x1111111111111111111111111111111111111111"

    def test_lei_mod97_validation_and_taxonomy_enforcement(self) -> None:
        self.assertTrue(verify_iso17442_lei_checksum(self.valid_lei))
        self.assertFalse(verify_iso17442_lei_checksum(self.valid_lei[:-2] + "99"))

        with self.assertRaises(ValidationError):
            self.engine.ingest_issuer_disclosure(
                {
                    "tenantId": "t-01",
                    "issuerLei": self.valid_lei,
                    "taxonomyVersion": "bluprynt-rwa-v2026.1",
                    "assetClassCode": "UNKNOWN_CODE",
                    "ipfsCid": "bafybeigdyrzt5sfp7udm7hu76uh7y26nf3efuylqabf3oclgtqy55fbzdi",
                    "confirmedReserveUnits": 500_000_000,
                    "chainId": 8453,
                    "registryAddress": self.registry,
                }
            )
        self.assertEqual(len(self.engine.dead_letter_queue), 1)

    def test_idempotent_event_anchoring_and_reorg_rollback(self) -> None:
        staged = self.engine.ingest_issuer_disclosure(
            {
                "tenantId": "t-01",
                "issuerLei": self.valid_lei,
                "taxonomyVersion": "bluprynt-rwa-v2026.1",
                "assetClassCode": "MICA_ART_COMMODITY_GOLD",
                "ipfsCid": "bafybeigdyrzt5sfp7udm7hu76uh7y26nf3efuylqabf3oclgtqy55fbzdi",
                "confirmedReserveUnits": 750_000_000,
                "chainId": 8453,
                "registryAddress": self.registry,
            }
        )
        self.assertEqual(staged.status, "STAGED")

        ev100 = OnChainAttestationEvent(
            chain_id=8453,
            block_number=100,
            block_hash="0x" + "aa" * 32,
            parent_hash="0x" + "99" * 32,
            tx_hash="0x" + "11" * 32,
            log_index=0,
            registry_address=self.registry,
            new_allocated_units=750_000_000,
            audit_report_hash=staged.report_digest_hex,
        )
        self.assertEqual(self.engine.process_onchain_event(ev100), "ANCHORED")
        self.assertEqual(staged.status, "ANCHORED")

        # Duplicate webhook / RPC delivery is ignored idempotently
        self.assertEqual(self.engine.process_onchain_event(ev100), "DUPLICATE_IGNORED")

        # Simulate L2 shallow reorg where block 101 has a different parent_hash than block 100
        ev101_reorg = OnChainAttestationEvent(
            chain_id=8453,
            block_number=101,
            block_hash="0x" + "cc" * 32,
            parent_hash="0x" + "bb" * 32,  # mismatches 0xaa..aa!
            tx_hash="0x" + "22" * 32,
            log_index=0,
            registry_address=self.registry,
            new_allocated_units=0,
            audit_report_hash="0x" + "ff" * 32,
        )
        self.engine.process_onchain_event(ev101_reorg)
        self.assertEqual(staged.status, "REORG_ORPHANED")


if __name__ == "__main__":
    unittest.main()
