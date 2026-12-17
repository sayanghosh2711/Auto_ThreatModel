"""
The shared contract.

Every stage of the pipeline — ingestion, architecture scoring, threat
generation, drift comparison, and the SAST integration — reads and
writes this shape. Nobody changes this file without telling the whole
team first: everyone else's code depends on these field names staying
stable. See the schema-change process in docs/onboarding-*.md and
CONTRIBUTING.md.
"""
from __future__ import annotations

from enum import Enum
from typing import Optional

from pydantic import BaseModel, Field


class NodeKind(str, Enum):
    EXTERNAL = "external"      # a user, browser, or another company's system
    PROCESS = "process"        # a service, API, or piece of running code
    DATASTORE = "datastore"    # a database, cache, queue, or file store


class Node(BaseModel):
    id: str = Field(description="Short unique id, e.g. 'gateway'")
    name: str = Field(description="Human-readable name, e.g. 'API gateway'")
    kind: NodeKind
    trust_zone: str = Field(description="Name of the trust boundary this node sits in")


class Flow(BaseModel):
    id: str
    source: str = Field(description="Node id this flow starts at")
    target: str = Field(description="Node id this flow ends at")
    protocol: Optional[str] = Field(default=None, description="e.g. HTTPS, gRPC, plain HTTP")
    encrypted: Optional[bool] = Field(default=None, description="None means unknown, not false")
    authenticated: Optional[bool] = None
    data_classification: Optional[str] = Field(
        default=None, description="e.g. public, internal, pii, secret"
    )


class TrustBoundary(BaseModel):
    id: str
    name: str
    node_ids: list[str] = Field(default_factory=list)


class Metadata(BaseModel):
    title: str
    version: int = 1
    source: str = Field(
        description="How this model was produced: 'manual-upload', 'code2dfd', 'ai-vision'"
    )


class SystemModel(BaseModel):
    metadata: Metadata
    nodes: list[Node]
    flows: list[Flow]
    trust_boundaries: list[TrustBoundary] = Field(default_factory=list)

    def node_by_id(self, node_id: str) -> Optional[Node]:
        return next((n for n in self.nodes if n.id == node_id), None)
