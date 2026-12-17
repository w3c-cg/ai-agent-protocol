"""Offline conformance and negative vectors for auditability / settlement records.

These checks are deliberately self-contained: they carry their own example
artifacts and do not read any ReSpec document, so they can run without a
network, a rendered specification, or a particular section anchor.

The example shapes are test-local illustrations of the vocabulary discussed in
issue #34 (commitment / decision / receipt records and an intent-derived
correlation key), the negative cases suggested in #44, and the tamper-evident,
offline-verifiable audit chain demonstrated in the 2026-04-08 CG meeting. They
do not define conformance requirements for, or endorse, any implementation.
"""

from __future__ import annotations

import copy
import hashlib
import json
import re
import unittest

RESULT_CLASSES = frozenset({"success", "partial_success", "failure", "unknown"})
RFC3339_UTC_MS = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$")

INTENT_TUPLE = {
    "agent_id": "did:wba:example.com:agent:merchant:settlement",
    "action_type": "com.example.settlement.release",
    "requested_scope": "payment.release:ceiling=120",
    "timestamp": "2026-12-16T09:12:34.567Z",
}

# sha256 over the RFC 8785 (JCS) canonical serialization of INTENT_TUPLE.
DECLARED_ACTION_REF = "b6329d492e8baa41b2c9bfff943e9f64260297f6dd412fe3fc2dfe39853965d0"

CONTEXT_DIGEST = hashlib.sha256(
    b"acceptance-criteria:SLA-42;proof-of-delivery:verified"
).hexdigest()

RECORD_CONTENTS = [
    {
        "record_type": "commitment",
        "authorized_scope": "payment.release:ceiling=120",
        "obligation": "deliver digital service SLA-42",
        "timestamp": "2026-12-16T09:12:34.567Z",
    },
    {
        "record_type": "decision",
        "context_digest": CONTEXT_DIGEST,
        "verdict": "approved",
        "denial": None,
        "timestamp": "2026-12-16T09:13:02.100Z",
    },
    {
        "record_type": "receipt",
        "result_class": "success",
        "settlement_attestation": {
            "scheme": "x402-settlement-attestation",
            "action_ref": DECLARED_ACTION_REF,
            "amount": "120",
            "currency": "USD",
        },
        "timestamp": "2026-12-16T09:14:41.009Z",
    },
]


def jcs(value):
    """Minimal RFC 8785 canonicalization for the JSON subset used here.

    Object keys are sorted by UTF-16 code units; strings are emitted without
    ASCII escaping. Examples use integers and strings only, so the ECMAScript
    number-serialization rules are not exercised.
    """
    if isinstance(value, dict):
        keys = sorted(value, key=lambda k: k.encode("utf-16-be"))
        return "{" + ",".join(
            json.dumps(k, ensure_ascii=False) + ":" + jcs(value[k]) for k in keys
        ) + "}"
    if isinstance(value, list):
        return "[" + ",".join(jcs(v) for v in value) + "]"
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"))


def correlation_key(intent_tuple):
    return hashlib.sha256(jcs(intent_tuple).encode("utf-8")).hexdigest()


def record_digest(record):
    payload = {k: v for k, v in record.items() if k != "digest"}
    return hashlib.sha256(jcs(payload).encode("utf-8")).hexdigest()


def build_chain(contents, action_ref):
    """Append prev / digest to each record, forming a hash-linked chain."""
    chain, prev = [], None
    for content in contents:
        record = dict(content)
        record["action_ref"] = action_ref
        record["prev"] = prev
        record["digest"] = record_digest(record)
        chain.append(record)
        prev = record["digest"]
    return chain


def verify_chain(chain):
    """Fully offline verification: no callback to the originating platform."""
    prev = None
    for record in chain:
        if record.get("prev") != prev:
            return False
        if record.get("digest") != record_digest(record):
            return False
        prev = record["digest"]
    return True


def authorize(presentation, *, trusted_signatures, seen_nonces, required_scope):
    """Reference verifier returning (approved, reason) for negative testing."""
    if not isinstance(presentation, dict):
        return False, "malformed evidence"
    if presentation.get("signature") not in trusted_signatures:
        return False, "identity invalid"
    if presentation.get("nonce") in seen_nonces:
        return False, "replayed presentation"
    scope = presentation.get("scope")
    if not isinstance(scope, list):
        return False, "malformed evidence"
    if not set(required_scope).issubset(set(scope)):
        return False, "authorization insufficient"
    return True, "approved"


class CorrelationKeyTest(unittest.TestCase):
    def test_action_ref_matches_jcs_sha256(self):
        self.assertEqual(correlation_key(INTENT_TUPLE), DECLARED_ACTION_REF)

    def test_canonicalization_is_independent_of_key_order(self):
        reordered = {
            "timestamp": INTENT_TUPLE["timestamp"],
            "requested_scope": INTENT_TUPLE["requested_scope"],
            "agent_id": INTENT_TUPLE["agent_id"],
            "action_type": INTENT_TUPLE["action_type"],
        }
        self.assertEqual(jcs(INTENT_TUPLE), jcs(reordered))
        self.assertEqual(correlation_key(reordered), DECLARED_ACTION_REF)

    def test_timestamp_has_one_exact_millisecond_string_form(self):
        self.assertRegex(INTENT_TUPLE["timestamp"], RFC3339_UTC_MS)
        for record in RECORD_CONTENTS:
            self.assertRegex(record["timestamp"], RFC3339_UTC_MS)
        epoch_carrier = dict(INTENT_TUPLE, timestamp=1765876354567)
        self.assertNotEqual(correlation_key(epoch_carrier), DECLARED_ACTION_REF)


class AccountabilityRecordTest(unittest.TestCase):
    def setUp(self):
        self.chain = build_chain(RECORD_CONTENTS, DECLARED_ACTION_REF)

    def test_chain_digests_are_recomputable(self):
        self.assertTrue(verify_chain(self.chain))
        for record in self.chain:
            self.assertEqual(record["digest"], record_digest(record))

    def test_records_are_linked_in_authority_order(self):
        self.assertEqual(
            [r["record_type"] for r in self.chain],
            ["commitment", "decision", "receipt"],
        )
        self.assertIsNone(self.chain[0]["prev"])
        self.assertEqual(self.chain[1]["prev"], self.chain[0]["digest"])
        self.assertEqual(self.chain[2]["prev"], self.chain[1]["digest"])
        for record in self.chain:
            self.assertEqual(record["action_ref"], DECLARED_ACTION_REF)

    def test_result_class_is_a_closed_outcome_classification(self):
        self.assertIn(self.chain[2]["result_class"], RESULT_CLASSES)

    def test_denial_lives_in_decision_record_not_in_receipt(self):
        self.assertIn("denial", self.chain[1])
        self.assertNotIn("denial", self.chain[2])
        self.assertNotIn("denial", self.chain[0])

    def test_receipt_binds_settlement_to_action_ref(self):
        attestation = self.chain[2]["settlement_attestation"]
        self.assertEqual(attestation["action_ref"], DECLARED_ACTION_REF)


class NegativeVectorTest(unittest.TestCase):
    def setUp(self):
        self.chain = build_chain(RECORD_CONTENTS, DECLARED_ACTION_REF)

    def test_tampering_breaks_offline_verification(self):
        tampered = copy.deepcopy(self.chain)
        tampered[1]["verdict"] = "denied"
        self.assertFalse(verify_chain(tampered))

    def test_altering_a_link_breaks_offline_verification(self):
        tampered = copy.deepcopy(self.chain)
        tampered[2]["prev"] = tampered[0]["digest"]
        self.assertFalse(verify_chain(tampered))

    def test_valid_signature_but_out_of_scope_is_rejected(self):
        presentation = {
            "signature": "sig-A",
            "nonce": "n-1",
            "scope": ["payment.read"],
        }
        approved, reason = authorize(
            presentation,
            trusted_signatures={"sig-A"},
            seen_nonces=set(),
            required_scope=["payment.release"],
        )
        self.assertFalse(approved)
        self.assertEqual(reason, "authorization insufficient")

    def test_replayed_presentation_is_rejected(self):
        presentation = {
            "signature": "sig-A",
            "nonce": "n-1",
            "scope": ["payment.release"],
        }
        approved, reason = authorize(
            presentation,
            trusted_signatures={"sig-A"},
            seen_nonces={"n-1"},
            required_scope=["payment.release"],
        )
        self.assertFalse(approved)
        self.assertEqual(reason, "replayed presentation")

    def test_malformed_evidence_is_rejected(self):
        presentation = {
            "signature": "sig-A",
            "nonce": "n-2",
            "scope": "not-a-list",
        }
        approved, reason = authorize(
            presentation,
            trusted_signatures={"sig-A"},
            seen_nonces=set(),
            required_scope=["payment.release"],
        )
        self.assertFalse(approved)
        self.assertEqual(reason, "malformed evidence")

    def test_valid_presentation_is_approved(self):
        presentation = {
            "signature": "sig-A",
            "nonce": "n-3",
            "scope": ["payment.release"],
        }
        approved, reason = authorize(
            presentation,
            trusted_signatures={"sig-A"},
            seen_nonces=set(),
            required_scope=["payment.release"],
        )
        self.assertTrue(approved)
        self.assertEqual(reason, "approved")


if __name__ == "__main__":
    unittest.main()
