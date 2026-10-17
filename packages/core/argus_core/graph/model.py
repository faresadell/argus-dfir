"""Entities, memberships and relationships produced by the correlation rules (all deterministic, all with provenance).

ASSURANCE (no numeric scores; each value has a fixed, documented meaning):
  exact_identity     the rule's identity key matched EXACTLY (e.g. identical SHA-256, identical host+pid+start time). Says the records
                     describe the same thing under that key; says nothing about causation, intent or about records the key does not cover.
  bounded_inference  the rule matched under documented conditions that are not identity (e.g. reversed endpoints within a time window).
                     Plausible, explainable, NOT proof: an unrelated pair could satisfy the same conditions.
  conflict           the records disagree on a value; the disagreement is recorded as it is and is not resolved.
"""
from __future__ import annotations

import uuid
from dataclasses import dataclass
from typing import Optional

from .schema import _NS, canonical

ASSURANCES = ("exact_identity", "bounded_inference", "conflict")
ENTITY_TYPES = ("file_content", "process", "host_event", "network_connection")
REL_TYPES = ("connection_peer", "process_connection", "conflicting_timestamps")


@dataclass(frozen=True)
class Entity:
    id: str
    case_id: str
    type: str
    key: str                  # canonical identity key, e.g. "sha256:<hex>"
    key_json: str             # the identity components, canonical JSON


@dataclass(frozen=True)
class Membership:
    entity_id: str
    artifact_id: str
    rule_id: str
    rule_version: str
    basis: str                # short, human-readable statement of the matched condition


@dataclass(frozen=True)
class Relationship:
    id: str
    case_id: str
    rule_id: str
    rule_version: str
    rel_type: str
    src_entity_id: str
    dst_entity_id: str
    assurance: str
    explanation: dict         # structured: matched values, the window used, limitations that applied
    supports: tuple           # artifact ids (sorted); each is validated against persisted artifacts/observations


@dataclass
class GraphResult:
    entities: list
    memberships: list
    relationships: list
    notes: list               # [{"rule":..., "reason":..., "artifact_ids":[...]}]: what was NOT evaluated and why


def entity_id(case_id: str, type_: str, key: str) -> str:
    return str(uuid.uuid5(_NS, canonical(["entity", case_id, type_, key])))


def relationship_id(case_id: str, rule_id: str, rule_version: str, rel_type: str, src: str, dst: str, supports: tuple) -> str:
    return str(uuid.uuid5(_NS, canonical(["rel", case_id, rule_id, rule_version, rel_type, sorted([src, dst]) if rel_type == "connection_peer" else [src, dst], sorted(supports)])))


@dataclass(frozen=True)
class GraphRequest:
    id: str
    case_id: str
    requested_by: str
    requested_at: str
    params: dict


@dataclass(frozen=True)
class GraphRun:
    """One execution (written in ONE transaction by the worker). `input_digest` hashes the sorted ids of every observation/evidence
    record that was read, so identical inputs + identical rule versions can be shown to give identical outputs."""
    id: str
    request_id: str
    case_id: str
    worker: str
    status: str                  # succeeded | failed
    started_at: str
    finished_at: str
    params: dict
    input_digest: str
    rule_versions: dict
    counts: dict
    notes: list
    error: str = ""
    seq: int = 0                 # recording order (assigned by the repository under the graph lock; 0 = not recorded / pre-Phase-9 row)
