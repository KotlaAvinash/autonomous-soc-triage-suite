"""Dual Graph Builder for Autonomous Agentic SOC.

Builds two clean, dashboard-ready JSON graphs per alert:
1. Agent Deployment & Communication Graph (`build_agent_graph`):
   - 3-tier hierarchy (Tier 1: SOC Supervisor, Tier 2: Core SOC Team, Tier 3: Category Sub-Agents)
   - Node telemetry (status, task_brief, output_summary, messages_sent, messages_received)
   - Typed directed communication edges (roundtable_discuss, sub_deploy, sub_discuss,
     sub_report_back, lead_report_back, supervisor_question, lead_answer, team_alignment)
2. Alert Entity & Process Correlation Graph (`build_entity_graph`):
   - Connects Alert -> Host -> Account -> Parent Process -> Target Process -> File Path -> External IPs / URLs / Hashes
"""
from __future__ import annotations

from typing import Any


def build_agent_graph(alert_detail: dict[str, Any]) -> dict[str, Any]:
    """Build enriched 3-tier Agent Deployment & Communication Graph."""
    agents = alert_detail.get("agents") or []
    messages = alert_detail.get("messages") or []
    plan = alert_detail.get("deployment_plan") or {}

    sent_counts: dict[str, int] = {}
    recv_counts: dict[str, int] = {}
    agent_cited_fields: dict[str, list[str]] = {}
    agent_verified: dict[str, bool] = {}

    for m in messages:
        f_ag = str(m.get("from_agent") or "")
        t_ag = str(m.get("to_agent") or "")
        meta = m.get("metadata") or {}
        sent_counts[f_ag] = sent_counts.get(f_ag, 0) + 1
        recv_counts[t_ag] = recv_counts.get(t_ag, 0) + 1
        cfields = meta.get("cited_fields") or []
        if cfields:
            existing = agent_cited_fields.setdefault(f_ag, [])
            for cf in cfields:
                if cf not in existing:
                    existing.append(cf)
        if meta.get("citation_verified") is False:
            agent_verified[f_ag] = False
        elif f_ag not in agent_verified:
            agent_verified[f_ag] = True

    spawn_reasons = {
        s.get("agent_id"): s.get("spawn_reason") or ""
        for s in (plan.get("sub_agents") or [])
        if isinstance(s, dict)
    }

    nodes = [
        {
            "id": a["agent_id"],
            "name": a["agent_name"],
            "role": a["role"],
            "tier": a["tier"],
            "parent_id": a.get("parent_agent_id") or "",
            "status": a.get("status") or "completed",
            "task_brief": a.get("task_brief") or "",
            "spawn_reason": spawn_reasons.get(a["agent_id"], ""),
            "output_summary": a.get("output_summary") or "",
            "messages_sent": sent_counts.get(a["agent_id"], 0),
            "messages_received": recv_counts.get(a["agent_id"], 0),
            "cited_fields": agent_cited_fields.get(a["agent_id"], []),
            "citation_verified": agent_verified.get(a["agent_id"], True),
        }
        for a in agents
    ]

    edges = [
        {
            "id": f"e{idx}",
            "seq": (m.get("metadata") or {}).get("seq", idx),
            "thread_id": (m.get("metadata") or {}).get("thread_id", "main"),
            "from": m["from_agent"],
            "to": m["to_agent"],
            "kind": m["kind"],
            "label": m["subject"],
            "detail": m["body"],
            "cited_fields": (m.get("metadata") or {}).get("cited_fields", []),
            "citation_verified": (m.get("metadata") or {}).get("citation_verified", True),
            "ts_utc": m["ts_utc"],
        }
        for idx, m in enumerate(messages, start=1)
    ]

    return {
        "alert_id": alert_detail.get("alert_id"),
        "alert_category": plan.get("alert_category", ""),
        "summary": {
            "total_agents": len(nodes),
            "core_team_agents": sum(1 for n in nodes if n["tier"] in ("manager", "core_team")),
            "sub_agents_deployed": sum(1 for n in nodes if n["tier"] == "sub_agent"),
            "total_messages": len(edges),
            "all_citations_verified": all(n["citation_verified"] for n in nodes) and all(e["citation_verified"] for e in edges),
            "tier": alert_detail.get("tier"),
            "priority": alert_detail.get("priority"),
            "verdict": alert_detail.get("verdict"),
        },
        "nodes": nodes,
        "edges": edges,
    }


def build_entity_graph(alert_detail: dict[str, Any]) -> dict[str, Any]:
    """Build CrowdStrike Attack & Entity Correlation Graph (Host -> User -> Process Tree -> IOCs)."""
    aid = str(alert_detail.get("alert_id") or "")
    norm = alert_detail.get("normalized") or {}

    nodes: list[dict[str, Any]] = []
    edges: list[dict[str, Any]] = []
    seen_nodes: set[str] = set()

    def add_node(nid: str, label: str, ntype: str, severity: str = "info") -> None:
        if nid and nid not in seen_nodes:
            seen_nodes.add(nid)
            nodes.append({"id": nid, "label": label, "type": ntype, "severity": severity})

    def add_edge(src: str, dst: str, relation: str) -> None:
        if src in seen_nodes and dst in seen_nodes and src != dst:
            edges.append({"from": src, "to": dst, "relation": relation})

    sev = str(alert_detail.get("severity") or "medium")
    add_node(f"alert:{aid}", f"{aid} ({alert_detail.get('priority')}/{alert_detail.get('tier')})", "alert", sev)

    host = str(norm.get("hostname") or alert_detail.get("hostname") or "")
    if host:
        add_node(f"host:{host}", host, "host", sev)
        add_edge(f"alert:{aid}", f"host:{host}", "detected_on")

    user = str(norm.get("username") or alert_detail.get("username") or "")
    if user and user != "unknown":
        add_node(f"user:{user}", user, "user", sev)
        if host:
            add_edge(f"host:{host}", f"user:{user}", "actor_account")

    parent = str(norm.get("parent_process") or "")
    proc = str(norm.get("process_name") or "")
    if parent:
        add_node(f"proc:{parent}", parent, "parent_process", "medium")
        if user and user != "unknown":
            add_edge(f"user:{user}", f"proc:{parent}", "ran")
        elif host:
            add_edge(f"host:{host}", f"proc:{parent}", "ran")
    if proc:
        add_node(f"proc:{proc}", proc, "process", sev)
        if parent:
            add_edge(f"proc:{parent}", f"proc:{proc}", "spawned")
        elif host:
            add_edge(f"host:{host}", f"proc:{proc}", "executed")

    anchor = f"proc:{proc}" if proc else (f"host:{host}" if host else f"alert:{aid}")
    for ioc in (norm.get("iocs") or [])[:12]:
        itype = str(ioc.get("type") or "ioc")
        val = str(ioc.get("value") or "")
        if not val or itype == "user":
            continue
        nid = f"{itype}:{val}"
        add_node(nid, val if len(val) <= 44 else f"{val[:41]}...", itype, sev)
        rel = "contacted" if itype in ("ip", "url") else "referenced"
        add_edge(anchor, nid, rel)

    return {
        "alert_id": aid,
        "summary": {"nodes": len(nodes), "edges": len(edges)},
        "nodes": nodes,
        "edges": edges,
    }
