"""Bounded case retrieval. Evidence text stays in the authenticated case view."""
import json

from .director import GOALS

WINDOW = 10
LIMIT = 30
VIEWS = ("hunts", "gaps", "all", "findings", "timeline", "hypotheses", "observations", "correlations")
FIELDS = (("findings", "item_id", "title", "detail"),
          ("correlations", "correlation_id", "title", "explanation"),
          ("hypotheses", "item_id", "title", "detail"),
          ("timeline", "event_id", "description", "normalized_utc"),
          ("timeline_unplaced", "event_id", "description", "source_timestamp"),
          ("observations", "item_id", "title", "detail"))


def hunt_search(hunts, query):
    hits = []
    count = 0
    needle = query.strip().casefold()
    for hunt in hunts:
        run = hunt.get("last_run") or {}
        outcome = run.get("status", "not run")
        if outcome == "matches":
            outcome += f" ({run['match_count']})"
        detail = " · ".join(filter(None, [hunt["state"], outcome, hunt.get("conclusion"),
                                          hunt.get("hypothesis"), hunt.get("conclusion_note")]))
        if any(needle in field.casefold() for field in (hunt["id"], hunt["title"], detail)):
            count += 1
            if len(hits) < LIMIT:
                hits.append(dict(request_id="", record_id=hunt["id"], title=hunt["title"][:240],
                                 detail=detail[:500], group="hunts", severity=None, agent=None))
    return dict(matches=count, hits=hits, runs=0, older_requests=False)


def gaps(req, tasks):
    from .report import task_coverage
    from .manager import coverage
    ids = (req["params"].get("scope") or {}).get("evidence_ids") or []
    classes, cover, _, _ = task_coverage(ids, tasks)
    rows = [{"evidence_id": ev, "classification": classes.get(ev, {}).get("evidence_type", "not classified"),
             "analysis": steps} for ev, steps in cover.items()]
    return [dict(id=c["evidence_id"], title=c["classification"] + " · " + c["status"].replace("_", " "),
                 detail=c["reason"]) for c in coverage(rows, []) if c["status"] != "analysed"]


def retrieve(requests, view, query, list_tasks=None):
    needle = query.strip().casefold()
    hits = []
    count = 0
    runs = 0
    for req in requests[:WINDOW]:
        result = req.get("result")
        if not result or req["status"] not in ("completed", "partial", "failed"):
            continue
        runs += 1
        fields = FIELDS
        if view == "gaps":
            result = {"gaps": gaps(req, list_tasks(req["id"]))}
            fields = (("gaps", "id", "title", "detail"),)
        for group, key, heading, body in fields:
            if view not in ("all", group.removesuffix("_unplaced")):
                continue
            for record in result.get(group, []):
                ref = record.get(key)
                if not ref:
                    continue
                title = str(record.get(heading) or "")
                detail = str(record.get(body) or "")
                if needle and not any(needle in field.casefold() for field in (ref, title, detail)):
                    continue
                count += 1
                if len(hits) < LIMIT:
                    hits.append(dict(request_id=req["id"], record_id=ref, group=group,
                                     title=title[:240], detail=detail[:500], severity=record.get("severity"),
                                     agent=(record.get("source") or {}).get("agent")))
    return dict(matches=count, runs=runs, older_requests=len(requests) > WINDOW, hits=hits)


# A model selects review language, never supplies arbitrary text to the case or audit log.
REVIEW = {
    "corroborate": "Compare the cited record with an independent source before drawing a conclusion.",
    "sequence": "Check the time and ordering against the case timeline, including events without a normalized timestamp.",
    "coverage": "Check whether the relevant sources were collected and analysed before interpreting a missing result.",
}


def prompt(hits, agent_ids):
    # Project onto trusted categorical values only. Never serialize a result or the search phrase.
    rows = []
    for hit in hits:
        level = hit["severity"]
        rows.append(dict(group=hit["group"], severity=level if level in ("critical", "high", "medium", "low") else "other",
                         specialist=hit["agent"] if hit["agent"] in agent_ids else "unknown"))
    return [{"role": "system", "content": "Choose one follow-up investigation goal and one supporting zero-based row index. "
                 'Reply only with JSON {"goal":"goal_id","index":0,"review":"corroborate"}. '
                 "Select one review focus from corroborate, sequence or coverage. Allowed goals: " + ", ".join(GOALS)},
                {"role": "user", "content": json.dumps(rows)}]


def suggest(hits, provider, agent_ids, *, messages=None):
    messages = messages or prompt(hits, agent_ids)
    try:
        result = json.loads(provider.complete(messages, max_tokens=64, temperature=0))
        if not isinstance(result, dict) or set(result) not in ({"goal", "index"}, {"goal", "index", "review"}):
            return None
        i, goal = result["index"], result["goal"]
        if type(i) is not int or not 0 <= i < len(hits) or goal not in GOALS:
            return None
        focus = result.get("review", "corroborate")
        hit = hits[i]
        narrative = f"{GOALS[goal][0]} may help assess this {hit['group'].replace('_', ' ')} record. {REVIEW[focus]}"
        return dict(goal=goal, title=GOALS[goal][0], request_id=hit["request_id"], record_id=hit["record_id"],
                    group=hit["group"], kind="ai_hypothesis", narrative=narrative)
    except (ValueError, TypeError, KeyError, IndexError, OSError, RecursionError):
        return None


# The executive may assign only eligible specialists. A specialist cannot delegate again.
SPECIALISTS = {
    "timeline": ("Timeline analyst", ("timeline", "timeline_unplaced", "correlations"), "sequence"),
    "incident": ("Incident reviewer", ("findings", "correlations"), "corroborate"),
    "hunting": ("Hunt reviewer", ("hunts", "hypotheses", "observations"), "corroborate"),
    "coverage": ("Coverage analyst", ("gaps", "observations", "timeline_unplaced"), "coverage"),
}


def assignments(hits):
    return {role: [h for h in hits if h["group"] in groups]
            for role, (_, groups, _) in SPECIALISTS.items() if any(h["group"] in groups for h in hits)}


def dispatch_prompt(eligible, agent_ids):
    summary = {role: json.loads(prompt(hits, agent_ids)[1]["content"]) for role, hits in eligible.items()}
    return [{"role": "system", "content": "You coordinate a defensive forensic review. Prioritize high severity, then missing coverage. "
             "Select one or two distinct specialist keys present in the supplied object. Return only a JSON array of their names, in priority order."},
            {"role": "user", "content": json.dumps(summary)}]


def dispatch(messages, provider, eligible):
    try:
        roles = json.loads(provider.complete(messages, max_tokens=64, temperature=0))
        if (isinstance(roles, list) and 1 <= len(roles) <= 2 and all(isinstance(r, str) and r in eligible for r in roles)
                and len(set(roles)) == len(roles)):
            return roles
    except (ValueError, TypeError, OSError, RecursionError):
        pass
    return []


def specialist_prompt(role, hits, agent_ids):
    name, _, focus = SPECIALISTS[role]
    messages = prompt(hits, agent_ids)
    messages[0]["content"] = (f"You are the {name} in a defensive forensic review. Focus on {focus}. "
                               "Select a goal appropriate to the source specialist. " + messages[0]["content"])
    return messages
