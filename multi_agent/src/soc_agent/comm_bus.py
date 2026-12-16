"""Typed Agentic Communication Bus for Multi-Agent SOC Deliberation.

Provides structured, sequenced messaging between SOC Supervisor, Core SOC Team, and Sub-Agents:
- `send()` — point-to-point typed message (delegation, report_back, fp_challenge, etc.)
- `broadcast()` — supervisor/lead broadcast to a group of agents
- `peer_ring_discuss()` — structured peer-to-peer discussion between deployed Sub-Agents
- `ask_and_answer()` — tracked Supervisor/FP alignment Q&A exchange with shared `thread_id`

Every message is atomically persisted to:
1. SQLite (`SOCStore.log_message`)
2. Per-alert `data/alerts/<alert_id>/agent_comms.jsonl` (`AlertAuditLogger`)
3. Live SSE subscribers (`/api/alerts/{id}/stream`)
"""
from __future__ import annotations

import threading
from dataclasses import asdict, dataclass, field
from typing import Any

from soc_agent.audit_logger import AlertAuditLogger
from soc_agent.models import utc_now
from soc_agent.store import SOCStore


@dataclass
class AgentMessage:
    seq: int
    alert_id: str
    ts_utc: str
    from_agent: str
    to_agent: str
    kind: str
    subject: str
    body: str
    thread_id: str = "main"
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


class AgentCommBus:
    """Sequenced multi-agent communication bus backed by SQLite, JSONL audit logs, and SSE."""

    def __init__(self, store: SOCStore, audit: AlertAuditLogger) -> None:
        self.store = store
        self.audit = audit
        self._lock = threading.Lock()
        self._seqs: dict[str, int] = {}

    def _next_seq(self, alert_id: str) -> int:
        with self._lock:
            n = self._seqs.get(alert_id, 0) + 1
            self._seqs[alert_id] = n
            return n

    def send(
        self,
        alert_id: str,
        *,
        from_agent: str,
        to_agent: str,
        kind: str,
        subject: str,
        body: str,
        thread_id: str = "main",
        metadata: dict[str, Any] | None = None,
    ) -> AgentMessage:
        seq = self._next_seq(alert_id)
        meta = dict(metadata or {})
        meta["seq"] = seq
        meta["thread_id"] = thread_id
        msg = AgentMessage(
            seq=seq,
            alert_id=alert_id,
            ts_utc=utc_now(),
            from_agent=from_agent,
            to_agent=to_agent,
            kind=kind,
            subject=subject,
            body=body,
            thread_id=thread_id,
            metadata=meta,
        )
        self.store.log_message(
            alert_id,
            from_agent=from_agent,
            to_agent=to_agent,
            kind=kind,
            subject=subject,
            body=body,
            metadata=meta,
        )
        self.audit.append_comm_event(alert_id, msg.to_dict())
        return msg

    def peer_ring_discuss(
        self,
        alert_id: str,
        sub_conclusions: dict[str, str],
        *,
        thread_id: str = "sub_peer_discussion",
    ) -> list[AgentMessage]:
        """Facilitate peer-to-peer discussion across all deployed Sub-Agents so each reviews peer findings."""
        ids = list(sub_conclusions.keys())
        sent: list[AgentMessage] = []
        if len(ids) < 2:
            return sent
        for idx, cur_id in enumerate(ids):
            nxt_id = ids[(idx + 1) % len(ids)]
            sent.append(
                self.send(
                    alert_id,
                    from_agent=cur_id,
                    to_agent=nxt_id,
                    kind="sub_discuss",
                    subject=f"Peer Sync: {cur_id} -> {nxt_id}",
                    body=sub_conclusions[cur_id],
                    thread_id=thread_id,
                    metadata={"peer_round": 1},
                )
            )
        return sent

    def ask_and_answer(
        self,
        alert_id: str,
        *,
        asker: str,
        responder: str,
        question_subject: str,
        question_body: str,
        answer_subject: str,
        answer_body: str,
        thread_id: str = "supervisor_alignment",
    ) -> tuple[AgentMessage, AgentMessage]:
        """Record a linked Question -> Answer alignment exchange."""
        q_msg = self.send(
            alert_id,
            from_agent=asker,
            to_agent=responder,
            kind="supervisor_question",
            subject=question_subject,
            body=question_body,
            thread_id=thread_id,
        )
        a_msg = self.send(
            alert_id,
            from_agent=responder,
            to_agent=asker,
            kind="lead_answer",
            subject=answer_subject,
            body=answer_body,
            thread_id=thread_id,
            metadata={"in_reply_to_seq": q_msg.seq},
        )
        return q_msg, a_msg
