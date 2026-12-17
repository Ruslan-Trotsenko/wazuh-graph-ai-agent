import argparse
import ipaddress
import json
import os
import re
import sys
import time
from datetime import datetime, timedelta, timezone

import ollama
import requests
import urllib3
from dotenv import load_dotenv
from neo4j import GraphDatabase

if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
load_dotenv()

NEO4J_URI = os.getenv("NEO4J_URI")
NEO4J_AUTH = (os.getenv("NEO4J_USER"), os.getenv("NEO4J_PASS"))
INDEXER_URL = (os.getenv("WAZUH_INDEXER_URL") or "").rstrip("/")
INDEXER_AUTH = (os.getenv("INDEXER_USER"), os.getenv("INDEXER_PASS"))
INDEXER_INDEX = os.getenv("INDEXER_INDEX", "wazuh-alerts-*")
INDEXER_FROM_TS = os.getenv("INDEXER_FROM_TS")
INDEXER_TO_TS = os.getenv("INDEXER_TO_TS")

OLLAMA_MODEL = os.getenv("OLLAMA_MODEL", "qwen3:14b")
OLLAMA_NUM_CTX = int(os.getenv("OLLAMA_NUM_CTX", "8192"))
_THINK_ENV = os.getenv("OLLAMA_THINK", "").strip().lower()
OLLAMA_THINK = False if _THINK_ENV in ("0", "false", "no") else (True if _THINK_ENV in ("1", "true", "yes") else None)
_CHAT_EXTRA_KWARGS = {"think": OLLAMA_THINK} if OLLAMA_THINK is not None else {}
METRICS_FILE = os.getenv("HYBRID_METRICS_FILE", "hybrid_metrics.jsonl")

WAZUH_API_URL = os.getenv("WAZUH_API_URL", "https://127.0.0.1:55000").rstrip("/")
WAZUH_API_USER = os.getenv("WAZUH_API_USER")
WAZUH_API_PASS = os.getenv("WAZUH_API_PASS")
WAZUH_AR_COMMAND = os.getenv("WAZUH_AR_COMMAND", "!firewall-drop")

_csv = lambda key, default="": [x.strip() for x in os.getenv(key, default).split(",") if x.strip()]
PROTECTED_IPS = set(_csv("PROTECTED_IPS", "127.0.0.1")) | {"127.0.0.1"}
MONITORED_HOSTS = _csv("MONITORED_HOSTS")
ETL_MIN_LEVEL = int(os.getenv("ETL_MIN_LEVEL", "5"))
ETL_INCLUDE_GROUPS = _csv("ETL_INCLUDE_GROUPS", "authentication_success,sudo,attack,exploit")
ETL_EXCLUDE_GROUPS = _csv("ETL_EXCLUDE_GROUPS", "rootcheck")
TRIGGER_GROUPS = set(_csv("TRIGGER_GROUPS", "sudo,attack,exploit,privilege_escalation,syscheck,web"))
TRIGGER_RULES = set(_csv("TRIGGER_RULES"))

DEFAULT_ALERTS_LIMIT = 10
DEFAULT_TRACE_LIMIT = 20
MAX_FULL_LOG_LEN = int(os.getenv("MAX_FULL_LOG_LEN", "1024"))
MAX_PROP_VAL_LEN = 256
MAX_DYNAMIC_PROPS = 30
USE_TIME_WINDOW = True  # Вимикається автоматично в режимі --watch

driver = GraphDatabase.driver(NEO4J_URI, auth=NEO4J_AUTH, notifications_min_severity="OFF")
ollama_client = ollama.Client(timeout=420)
http_session = requests.Session()
http_session.verify = False
_WAZUH_TOKEN_CACHE = {"token": None, "expires_at": 0.0}

GENERATION_OPTIONS = {
    "temperature": 0.15,
    "top_p": 0.8,
    "top_k": 20,
    "min_p": 0.0,
    "repeat_penalty": 1.1,
    "num_ctx": OLLAMA_NUM_CTX,
    "num_predict": 1500,
}

AR_COMMAND = re.compile(
    r"^\s*(?:(?:так|ок|добре|давай|виконай)[,\s]+)*(підтвердж\w*|заблок\w*|блок\w*|active\s+response)",
    re.IGNORECASE,
)
RE_HAS_IP = re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}\b")
RE_REC_SPLIT = re.compile(r"рекомендаці[їй][^:\n]*:?", re.IGNORECASE)
RE_CLAUSE_SPLIT = re.compile(r";|\.\s+")
RE_LINE_NEG = re.compile(
    r"(?:не\s+потрібн|не\s+потребує|не\s+блокуват|не\s+вимагає|легітимн|штатн\w*|без\s+ознак|немає\s+ознак)",
    re.IGNORECASE,
)
RE_BLOCK_INTENT = re.compile(
    r"(?:заблок\w*|блокуван\w*|блокуват\w*|ізолюват\w*|firewall-drop|active\s+response)",
    re.IGNORECASE,
)
RE_SRC_IP = re.compile(r"(?:from|rhost=|src=|client\s+)\s*(\d{1,3}(?:\.\d{1,3}){3})", re.IGNORECASE)
RE_USER = re.compile(r"(?:for (?:invalid user )?|user=)([A-Za-z0-9._-]+)", re.IGNORECASE)
RE_SAFE_KEY = re.compile(r"[^a-zA-Z0-9_]+")

CORE_ALERT_KEYS = {
    "id", "timestamp", "rule_id", "level", "description", "desc",
    "groups", "mitre", "decoder", "location", "full_log", "_just_created",
}


def _clean_str(value) -> str | None:
    if value is None:
        return None
    text = str(value).strip()
    return text or None


def _get_nested(obj: dict, *paths) -> str | None:
    for path in paths:
        cur = obj
        for key in path:
            cur = cur.get(key) if isinstance(cur, dict) else None
            if cur is None:
                break
        if val := _clean_str(cur):
            return val
    return None


def _flatten_props(obj, prefix: str, out: dict, depth: int = 0):
    """Розгортає вкладені поля Wazuh (data, syscheck) у плоскі властивості Neo4j."""
    if not isinstance(obj, dict) or depth > 3 or len(out) >= MAX_DYNAMIC_PROPS:
        return
    for raw_k, val in obj.items():
        if len(out) >= MAX_DYNAMIC_PROPS or val is None:
            break
        safe_k = RE_SAFE_KEY.sub("_", str(raw_k)).strip("_")
        if not safe_k:
            continue
        key = f"{prefix}_{safe_k}"
        if isinstance(val, dict):
            _flatten_props(val, key, out, depth + 1)
        elif isinstance(val, (bool, int, float)):
            out[key] = val
        elif isinstance(val, str):
            if s := val.strip().replace("\n", " "):
                out[key] = s[:MAX_PROP_VAL_LEN]
        elif isinstance(val, list) and val:
            if all(isinstance(x, str) for x in val):
                cleaned = [x.strip()[:MAX_PROP_VAL_LEN] for x in val if x.strip()]
                if cleaned:
                    out[key] = cleaned[:20]
            elif all(isinstance(x, (int, float)) and not isinstance(x, bool) for x in val):
                out[key] = val[:20]
            else:
                out[key] = json.dumps(val, ensure_ascii=False, default=str)[:MAX_PROP_VAL_LEN]


def run_read_query(cypher: str, params: dict | None = None) -> list[dict]:
    with driver.session() as session:
        return session.execute_read(lambda tx: [r.data() for r in tx.run(cypher, params or {})])


def _short_ts(ts) -> str:
    if not ts:
        return "-"
    s = str(ts).strip()
    try:
        norm = re.sub(r"\.\d+", "", s)
        norm = re.sub(r"Z$", "+00:00", norm)
        norm = re.sub(r"([+-]\d{2})(\d{2})$", r"\1:\2", norm)
        dt = datetime.fromisoformat(norm)
        if dt.tzinfo is not None:
            dt = dt.astimezone()
        return dt.strftime("%Y-%m-%d %H:%M:%S")
    except ValueError:
        return s[:19].replace("T", " ")


def _is_subpath(short_sig: tuple, long_sig: tuple) -> bool:
    m = len(short_sig)
    return m <= len(long_sig) and any(
        long_sig[i : i + m] == short_sig for i in range(len(long_sig) - m + 1)
    )


def _as_list(val) -> list:
    return val if isinstance(val, list) else ([val] if val else [])


def _format_timeline(rows: list[dict]) -> str:
    if not rows:
        return "Подій не знайдено."
    grouped = []
    for r in rows:
        key = (r.get("host"), r.get("src_ip"), r.get("user"), r.get("rule_id"))
        ts = _short_ts(r.get("time"))
        if grouped and grouped[-1]["key"] == key:
            grouped[-1]["end"] = ts
            grouped[-1]["count"] += 1
        else:
            grouped.append({
                "key": key, "start": ts, "end": ts, "count": 1,
                "host": r.get("host") or "-", "src_ip": r.get("src_ip") or "-",
                "user": r.get("user") or "-", "rule_id": r.get("rule_id") or "-",
                "level": r.get("level"), "desc": r.get("desc") or "",
                "mitre": _as_list(r.get("mitre")),
            })

    lines = []
    max_lvl = max((int(r.get("level") or 0) for r in rows), default=0)
    if max_lvl <= 3:
        lines.append(
            "[Фактичний підсумок: 0 подій рівня >=5 — лише інформаційні події (lvl<=3); "
            "теги MITRE у низькорівневих правилах є стандартною класифікацією Wazuh і не підтверджують компрометацію]"
        )
    for g in grouped:
        t_str = g["start"] if g["start"] == g["end"] else f"{g['start']}..{g['end'][11:]}"
        cnt_str = f" (x{g['count']})" if g["count"] > 1 else ""
        mitre_str = f" | MITRE: {','.join(g['mitre'])}" if (g["mitre"] and max_lvl > 3) else ""
        lines.append(
            f"- {t_str} | host={g['host']} | src_ip={g['src_ip']} | user={g['user']} | "
            f"rule={g['rule_id']} lvl={g['level']}{cnt_str}: {g['desc']}{mitre_str}"
        )
    return "\n".join(lines)


def extract_ar_candidates(report: str) -> tuple[str, list[str]]:
    """Виділяє блок рекомендацій та IP для блокування, відсіюючи фрази із запереченням."""
    parts = RE_REC_SPLIT.split(report or "")
    rec_text = parts[-1].strip() if len(parts) > 1 else ""
    if not rec_text:
        return "", []

    has_block_intent = False
    ips = []
    for line in rec_text.splitlines():
        for clause in RE_CLAUSE_SPLIT.split(line):
            if RE_LINE_NEG.search(clause):
                continue
            if RE_BLOCK_INTENT.search(clause):
                has_block_intent = True
            for ip in RE_HAS_IP.findall(clause):
                if ip not in PROTECTED_IPS and ip not in ips:
                    ips.append(ip)
    return rec_text, (ips if has_block_intent else [])


# =====================================================================
# 1. УНІВЕРСАЛЬНИЙ ІНКРЕМЕНТАЛЬНИЙ ETL: WAZUH INDEXER -> NEO4J
# =====================================================================

def _indexer_query(body: dict) -> dict:
    if not INDEXER_URL:
        raise RuntimeError("У .env не задано WAZUH_INDEXER_URL.")
    resp = http_session.post(
        f"{INDEXER_URL}/{INDEXER_INDEX}/_search",
        auth=INDEXER_AUTH,
        json={**body, "collapse": {"field": "id"}},
        timeout=60,
    )
    resp.raise_for_status()
    return resp.json()


def _detect_neo4j_ts_is_string() -> bool:
    with driver.session() as s:
        rec = s.run("MATCH (a:Alert) WHERE a.timestamp IS NOT NULL RETURN a.timestamp AS ts LIMIT 1").single()
        return bool(rec and isinstance(rec["ts"], str))


def _get_neo4j_stats() -> tuple[int, str | None]:
    rows = run_read_query("MATCH (a:Alert) RETURN count(a) AS cnt, toString(max(a.timestamp)) AS max_ts")
    return (int(rows[0]["cnt"]), rows[0].get("max_ts")) if rows else (0, None)


def ensure_neo4j_schema():
    stmts = (
        "CREATE CONSTRAINT alert_id_uniq IF NOT EXISTS FOR (a:Alert) REQUIRE a.id IS UNIQUE",
        "CREATE CONSTRAINT host_name_uniq IF NOT EXISTS FOR (h:Host) REQUIRE h.name IS UNIQUE",
        "CREATE CONSTRAINT ip_addr_uniq IF NOT EXISTS FOR (i:IP_Address) REQUIRE i.address IS UNIQUE",
        "CREATE CONSTRAINT user_name_uniq IF NOT EXISTS FOR (u:User) REQUIRE u.name IS UNIQUE",
        "CREATE INDEX alert_ts_idx IF NOT EXISTS FOR (a:Alert) ON (a.timestamp)",
    )
    with driver.session() as s:
        for stmt in stmts:
            s.run(stmt)


def _parse_indexer_hit_for_etl(hit: dict) -> dict | None:
    src = hit.get("_source", {})
    alert_id = _clean_str(src.get("id") or hit.get("_id"))
    ts = _clean_str(src.get("@timestamp"))
    if not alert_id or not ts:
        return None

    rule = src.get("rule") or {}
    agent = src.get("agent") or {}
    full_log_raw = (src.get("full_log") or "").strip().replace("\n", " ")

    src_ip = _get_nested(
        src,
        ("data", "srcip"),
        ("data", "win", "eventdata", "ipAddress"),
        ("data", "aws", "sourceIPAddress"),
        ("data", "src_ip"),
    )
    if not src_ip and full_log_raw and (m := RE_SRC_IP.search(full_log_raw)):
        src_ip = m.group(1)

    user_name = _get_nested(
        src,
        ("data", "srcuser"),
        ("data", "dstuser"),
        ("data", "win", "eventdata", "targetUserName"),
        ("data", "win", "eventdata", "subjectUserName"),
        ("data", "audit", "euid"),
        ("data", "aws", "userIdentity", "userName"),
    )
    if not user_name and full_log_raw and (m := RE_USER.search(full_log_raw)):
        user_name = m.group(1)

    details: dict = {}
    _flatten_props(src.get("data"), "data", details)
    _flatten_props(src.get("syscheck"), "fim", details)

    return {
        "id": alert_id,
        "timestamp": ts,
        "host": _clean_str(agent.get("name")),
        "host_ip": _clean_str(agent.get("ip")),
        "src_ip": src_ip,
        "user": user_name,
        "process": _get_nested(
            src,
            ("predecoder", "program_name"),
            ("data", "audit", "exe"),
            ("data", "win", "eventdata", "image"),
            ("decoder", "name"),
        ),
        "rule_id": _clean_str(rule.get("id")) or "-",
        "level": int(rule.get("level", 0) or 0),
        "description": rule.get("description") or "",
        "groups": list(rule.get("groups") or []),
        "mitre": _as_list((rule.get("mitre") or {}).get("id")),
        "decoder": _get_nested(src, ("decoder", "name")),
        "location": _clean_str(src.get("location")),
        "full_log": full_log_raw[:MAX_FULL_LOG_LEN] if full_log_raw else None,
        "details": details,
    }


def refresh_attack_graph() -> dict:
    """Матеріалізує ребра (Host)-[:HAS_IP]->(IP_Address) та агреговані (IP_Address)-[:ACCESSED]->(Host)."""
    has_ip_cypher = """
    MATCH (h:Host) WHERE h.ip IS NOT NULL AND trim(h.ip) <> ''
    MERGE (ip:IP_Address {address: h.ip})
    MERGE (h)-[r:HAS_IP]->(ip)
    RETURN count(r) AS cnt
    """
    accessed_cypher = """
    MATCH (ip:IP_Address)<-[:FROM_IP]-(a:Alert)-[:ON_HOST]->(h:Host)
    OPTIONAL MATCH (a)-[:AS_USER]->(u:User)
    WITH ip, h,
         min(a.timestamp) AS first_seen, max(a.timestamp) AS last_seen,
         count(DISTINCT a) AS alerts, max(a.level) AS max_level,
         collect(DISTINCT u.name) AS users,
         min(CASE
             WHEN 'authentication_success' IN coalesce(a.groups, [])
               OR toLower(coalesce(a.description, '')) CONTAINS 'followed by a success'
               OR toLower(coalesce(a.description, '')) CONTAINS 'authentication success'
               OR toLower(coalesce(a.description, '')) CONTAINS 'login success'
               OR toLower(coalesce(a.description, '')) CONTAINS 'successful login'
               OR toLower(coalesce(a.description, '')) CONTAINS 'logon success'
             THEN a.timestamp
         END) AS first_success
    MERGE (ip)-[r:ACCESSED]->(h)
    SET r.first_seen = first_seen, r.last_seen = last_seen, r.alerts = alerts,
        r.max_level = max_level, r.users = users, r.first_success = first_success
    RETURN count(r) AS cnt
    """
    with driver.session() as s:
        return {
            "has_ip": s.run(has_ip_cypher).single()["cnt"],
            "accessed": s.run(accessed_cypher).single()["cnt"],
        }


def sync_indexer_to_neo4j(
    since_ts: str | None = None,
    lookback_minutes: int = 15,
    batch_limit: int = 5000,
    refresh: bool = True,
) -> list[dict]:
    """Інкрементально завантажує нові події з Wazuh Indexer у Neo4j."""
    existing_max = None if since_ts else _get_neo4j_stats()[1]
    if since_ts:
        ts_range = {"gt": since_ts}
    elif existing_max:
        ts_range = {"gt": existing_max}
    elif USE_TIME_WINDOW and INDEXER_FROM_TS:
        ts_range = {"gte": INDEXER_FROM_TS}
    else:
        wm = (datetime.now(timezone.utc) - timedelta(minutes=lookback_minutes)).strftime("%Y-%m-%dT%H:%M:%S.000Z")
        ts_range = {"gt": wm}

    if USE_TIME_WINDOW and INDEXER_TO_TS:
        ts_range["lte"] = INDEXER_TO_TS

    filters = [{"range": {"@timestamp": ts_range}}]
    if MONITORED_HOSTS:
        filters.append({"terms": {"agent.name": MONITORED_HOSTS}})

    query_body = {
        "size": batch_limit,
        "sort": [{"@timestamp": {"order": "asc"}}],
        "query": {
            "bool": {
                "filter": filters,
                "should": [{"range": {"rule.level": {"gte": ETL_MIN_LEVEL}}}]
                + [{"term": {"rule.groups": g}} for g in ETL_INCLUDE_GROUPS],
                "minimum_should_match": 1,
                "must_not": [{"term": {"rule.groups": g}} for g in ETL_EXCLUDE_GROUPS],
            }
        },
    }

    hits = _indexer_query(query_body).get("hits", {}).get("hits", [])
    rows = [r for h in hits if (r := _parse_indexer_hit_for_etl(h)) is not None]
    if not rows:
        return []

    ts_expr = "r.timestamp" if _detect_neo4j_ts_is_string() else "datetime(r.timestamp)"
    cypher = f"""
    UNWIND $rows AS r
    MERGE (a:Alert {{id: r.id}})
    ON CREATE SET
        a.timestamp = {ts_expr}, a.rule_id = r.rule_id, a.level = r.level,
        a.description = r.description, a.groups = r.groups, a.mitre = r.mitre,
        a.decoder = r.decoder, a.location = r.location, a.full_log = r.full_log,
        a._just_created = true
    ON MATCH SET
        a.groups = coalesce(a.groups, r.groups), a.decoder = coalesce(a.decoder, r.decoder),
        a.location = coalesce(a.location, r.location), a.full_log = coalesce(a.full_log, r.full_log),
        a._just_created = false
    SET a += r.details
    FOREACH (_ IN CASE WHEN r.host IS NOT NULL THEN [1] ELSE [] END |
        MERGE (h:Host {{name: r.host}}) SET h.ip = coalesce(r.host_ip, h.ip)
        MERGE (a)-[:ON_HOST]->(h)
    )
    FOREACH (_ IN CASE WHEN r.src_ip IS NOT NULL THEN [1] ELSE [] END |
        MERGE (ip:IP_Address {{address: r.src_ip}}) MERGE (a)-[:FROM_IP]->(ip)
    )
    FOREACH (_ IN CASE WHEN r.user IS NOT NULL THEN [1] ELSE [] END |
        MERGE (u:User {{name: r.user}}) MERGE (a)-[:AS_USER]->(u)
    )
    FOREACH (_ IN CASE WHEN r.host IS NOT NULL AND r.process IS NOT NULL THEN [1] ELSE [] END |
        MERGE (h2:Host {{name: r.host}})
        MERGE (p:Process {{host: r.host, name: r.process}})
        MERGE (h2)-[:RUNS]->(p) MERGE (a)-[:BY_PROCESS]->(p)
    )
    WITH a, r WHERE a._just_created = true
    REMOVE a._just_created
    RETURN r.id AS id
    """
    ensure_neo4j_schema()
    created_ids = set()
    with driver.session() as session:
        for start in range(0, len(rows), 500):
            created_ids.update(rec["id"] for rec in session.run(cypher, rows=rows[start : start + 500]))
        session.run("MATCH (a:Alert) WHERE a._just_created IS NOT NULL REMOVE a._just_created")

    if created_ids and refresh:
        refresh_attack_graph()
    return [r for r in rows if r["id"] in created_ids]


def check_lateral_candidates(users: set[str]) -> list[dict]:
    """Перевіряє в Neo4j, чи є серед нових користувачів активність на >1 хості з аномаліями (lvl>=5)."""
    if not users:
        return []
    cypher = """
    MATCH (u:User)<-[:AS_USER]-(a:Alert)-[:ON_HOST]->(h:Host)
    WHERE u.name IN $users
    WITH u.name AS user, collect(DISTINCT h.name) AS hosts, max(toInteger(a.level)) AS max_lvl
    WHERE size(hosts) > 1 AND max_lvl >= 5
    RETURN user, hosts, max_lvl
    """
    return run_read_query(cypher, {"users": list(users)})


# =====================================================================
# 2. ІНСТРУМЕНТИ ГРАФА NEO4J (+ РЕЗЕРВНИЙ АРХІВ WAZUH INDEXER)
# =====================================================================

def get_recent_alerts(min_level: int = 3, limit: int = DEFAULT_ALERTS_LIMIT, sort_by: str = "time") -> str:
    tie = "coalesce(host, '') DESC, coalesce(src_ip, '') DESC, coalesce(user, '') DESC, coalesce(rule_id, '') DESC"
    order_clause = (
        f"ORDER BY level DESC, last_seen DESC, {tie}"
        if str(sort_by or "time").strip().lower() == "level"
        else f"ORDER BY last_seen DESC, level DESC, {tie}"
    )
    cypher = f"""
    MATCH (a:Alert) WHERE a.level >= $min_level
    OPTIONAL MATCH (a)-[:ON_HOST]->(h:Host)
    OPTIONAL MATCH (a)-[:FROM_IP]->(ip:IP_Address)
    OPTIONAL MATCH (a)-[:AS_USER]->(u:User)
    WITH h.name AS host, ip.address AS src_ip, u.name AS user,
         a.rule_id AS rule_id, a.level AS level, a.description AS desc, a.mitre AS mitre,
         count(a) AS cnt, toString(max(a.timestamp)) AS last_seen
    RETURN last_seen, host, src_ip, user, rule_id, level, desc, mitre, cnt
    {order_clause} LIMIT $limit
    """
    rows = run_read_query(cypher, {"min_level": int(min_level), "limit": int(limit)})
    if not rows:
        return "Подій із таким рівнем не знайдено."
    lines = []
    for r in rows:
        mitre_list = _as_list(r.get("mitre"))
        mitre_str = f" | MITRE: {','.join(mitre_list)}" if mitre_list else ""
        lines.append(
            f"- {_short_ts(r['last_seen'])} | host={r['host'] or '-'} | src_ip={r['src_ip'] or '-'} | "
            f"user={r['user'] or '-'} | rule={r['rule_id']} lvl={r['level']} (x{r['cnt']}): {r['desc']}{mitre_str}"
        )
    return "\n".join(lines)


def get_entities_summary() -> str:
    hosts = run_read_query("MATCH (h:Host) RETURN h.name AS name, h.ip AS ip ORDER BY h.name ASC")
    users = run_read_query("""
        MATCH (u:User)<-[:AS_USER]-(a:Alert)
        OPTIONAL MATCH (a)-[:ON_HOST]->(h:Host)
        OPTIONAL MATCH (a)-[:FROM_IP]->(ip:IP_Address)
        RETURN u.name AS user, collect(DISTINCT h.name) AS hosts, collect(DISTINCT ip.address) AS src_ips,
               count(a) AS total_alerts, min(a.level) AS min_lvl, max(a.level) AS max_lvl
        ORDER BY max_lvl DESC, total_alerts DESC, user ASC
    """)
    ips = run_read_query("""
        MATCH (ip:IP_Address)<-[:FROM_IP]-(a:Alert)
        OPTIONAL MATCH (a)-[:ON_HOST]->(h:Host)
        OPTIONAL MATCH (a)-[:AS_USER]->(u:User)
        RETURN ip.address AS ip, collect(DISTINCT h.name) AS hosts, collect(DISTINCT u.name) AS users,
               count(a) AS total_alerts, min(a.level) AS min_lvl, max(a.level) AS max_lvl
        ORDER BY max_lvl DESC, total_alerts DESC, ip ASC
    """)

    out = ["Хости в інфраструктурі:"] + [f"- host={h['name']} | ip={h.get('ip') or '-'}" for h in hosts]
    out.append("\nКористувачі в графі:")
    for u in users:
        tag = " | [лише інформаційні події lvl<=3, без аномалій]" if (u["max_lvl"] or 0) <= 3 else ""
        out.append(
            f"- user={u['user']} | hosts={sorted(u['hosts'])} | src_ips={sorted(u['src_ips'])} | "
            f"alerts={u['total_alerts']} | level={u['min_lvl']}..{u['max_lvl']}{tag}"
        )
    out.append("\nIP-адреси джерел у графі:")
    for ip in ips:
        tag = " | [лише інформаційні події lvl<=3, без аномалій]" if (ip["max_lvl"] or 0) <= 3 else ""
        out.append(
            f"- ip={ip['ip']} | hosts={sorted(ip['hosts'])} | users={sorted(ip['users'])} | "
            f"alerts={ip['total_alerts']} | level={ip['min_lvl']}..{ip['max_lvl']}{tag}"
        )
    return "\n".join(out)


def get_rules_stats(host_name: str = "", limit: int = 10) -> str:
    host = (host_name or "").strip()
    rows = run_read_query(
        """
        MATCH (a:Alert)-[:ON_HOST]->(h:Host)
        WHERE $host = '' OR h.name = $host
        RETURN h.name AS host, a.rule_id AS rule_id, coalesce(a.description, a.desc, '') AS desc,
               max(toInteger(a.level)) AS max_lvl, count(a) AS cnt
        ORDER BY cnt DESC, max_lvl DESC LIMIT $limit
        """,
        {"host": host, "limit": int(limit)},
    )
    if not rows:
        return f"Подій для {'хоста ' + host if host else 'графа'} не знайдено."
    total = sum(r["cnt"] for r in rows)
    scope = f"хоста {host}" if host else "всіх хостів"
    return "\n".join(
        [f"[Статистика правил для {scope} | топ-{len(rows)}, всього у вибірці: {total}]"]
        + [f"- host={r['host']} | rule={r['rule_id']} | count={r['cnt']} | max_lvl={r['max_lvl']} | desc={r['desc']}" for r in rows]
    )


def _trace_activity(by_ip: bool, value: str, limit: int) -> str:
    if by_ip:
        match = "MATCH (a:Alert)-[:FROM_IP]->(ip:IP_Address {address: $val})\nOPTIONAL MATCH (a)-[:AS_USER]->(u:User)"
    else:
        match = "MATCH (a:Alert)-[:AS_USER]->(u:User {name: $val})\nOPTIONAL MATCH (a)-[:FROM_IP]->(ip:IP_Address)"
    cypher = f"""
    {match}
    OPTIONAL MATCH (a)-[:ON_HOST]->(h:Host)
    RETURN toString(a.timestamp) AS time, h.name AS host, ip.address AS src_ip, u.name AS user,
           a.rule_id AS rule_id, a.level AS level, a.description AS desc, a.mitre AS mitre
    ORDER BY a.timestamp DESC, a.id DESC LIMIT $limit
    """
    return _format_timeline(list(reversed(run_read_query(cypher, {"val": value, "limit": int(limit)}))))


def trace_ip_activity(ip_address: str, limit: int = DEFAULT_TRACE_LIMIT) -> str:
    return _trace_activity(True, ip_address, limit)


def trace_user_activity(user_name: str, limit: int = DEFAULT_TRACE_LIMIT) -> str:
    return _trace_activity(False, user_name, limit)


def find_attack_paths(ip_address: str = "", max_hops: int = 3) -> str:
    """Багатохоповий обхід графа IP -> Host -> IP -> Host із перевіркою успішного входу та хронології."""
    ip = (ip_address or "").strip()
    if ip:
        hops_lim = min(max(int(max_hops), 1), 4)
        match_head = f"MATCH p = (src:IP_Address)-[:ACCESSED|HAS_IP*1..{2 * hops_lim - 1}]->(:Host)"
        ip_filter = "any(n IN nodes(p) WHERE n:IP_Address AND n.address = $ip) AND "
        min_hops, params = 1, {"ip": ip}
    else:
        hops_lim = min(max(int(max_hops), 2), 4)
        match_head = f"MATCH p = (src:IP_Address)-[:ACCESSED|HAS_IP*3..{2 * hops_lim - 1}]->(:Host)"
        ip_filter = ""
        min_hops, params = 2, {}

    cypher = f"""
    {match_head}
    WHERE {ip_filter}all(n IN nodes(p) WHERE size([x IN nodes(p) WHERE x = n]) = 1)
    WITH p, [r IN relationships(p) WHERE type(r) = 'ACCESSED'] AS hops
    WHERE size(hops) >= {min_hops}
      AND all(i IN range(0, size(hops) - 2)
              WHERE hops[i].first_success IS NOT NULL
                AND hops[i + 1].last_seen >= hops[i].first_success
                AND (any(j IN range(0, i) WHERE coalesce(hops[j].max_level, 0) >= 5)
                     OR size([u IN coalesce(hops[i].users, []) WHERE u IN coalesce(hops[i + 1].users, [])]) > 0))
    RETURN [r IN hops | {{
        ip: startNode(r).address, host: endNode(r).name,
        first: toString(r.first_seen), last: toString(r.last_seen),
        alerts: r.alerts, lvl: coalesce(r.max_level, 0),
        users: coalesce(r.users, []), ok: toString(r.first_success)
    }}] AS steps, size(hops) AS n
    ORDER BY n DESC LIMIT 50
    """
    rows = run_read_query(cypher, params)
    if not rows:
        return f"Маршрутів переходів від IP {ip} не знайдено." if ip else "Багатохопових маршрутів (>=2 хопів) не виявлено."

    kept, kept_sigs = [], []
    for r in rows:
        sig = tuple((s["ip"], s["host"]) for s in r["steps"])
        if not any(_is_subpath(sig, k) for k in kept_sigs):
            kept.append(r)
            kept_sigs.append(sig)

    kept.sort(
        key=lambda r: (
            1 if int(r["steps"][0].get("lvl") or 0) >= 5 else 0,
            max((int(s.get("lvl") or 0) for s in r["steps"]), default=0),
            r["n"],
        ),
        reverse=True,
    )

    out = []
    for r in kept[:5]:
        steps = r["steps"]
        parts = []
        for s in steps:
            f_s, l_s = _short_ts(s["first"]), _short_ts(s["last"])
            span = f_s if f_s == l_s else f"{f_s}..{l_s[11:]}"
            ok_s = _short_ts(s["ok"]) if s["ok"] else "немає"
            parts.append(
                f"{s['ip']} => {s['host']} ({span}, алертів {s['alerts']}, макс. lvl {s['lvl']}, "
                f"користувачі: {','.join(sorted(s['users'])) or '-'}, перший успішний вхід: {ok_s})"
            )
        entry_lvl = int(steps[0].get("lvl") or 0)
        max_lvl = max((int(s.get("lvl") or 0) for s in steps), default=0)
        note = ""
        if max_lvl <= 3:
            note = " | [лише інформаційні події lvl<=3 — ймовірний штатний bastion-перехід]"
        elif entry_lvl <= 3:
            note = " | [початковий хоп має lvl<=3; перевір зв'язок через trace_ip_activity/trace_user_activity]"
        out.append(f"- [{r['n']} хоп.] " + " -> ".join(parts) + note)
    return "\n".join(out)


def run_cypher_readonly(query: str) -> str:
    if re.search(r"\b(CREATE|MERGE|DELETE|DETACH|SET|REMOVE|DROP|CALL|FOREACH|LOAD\s+CSV)\b", query, re.IGNORECASE):
        return "Помилка: дозволені лише read-only Cypher-запити (MATCH / RETURN)."
    schema_hint = (
        "Схема Neo4j 5: (a:Alert)-[:ON_HOST]->(h:Host), (a)-[:FROM_IP]->(i:IP_Address), "
        "(a)-[:AS_USER]->(u:User), (a)-[:BY_PROCESS]->(p:Process), (h)-[:RUNS]->(p), "
        "(h)-[:HAS_IP]->(i), (i)-[:ACCESSED]->(h). Поля Alert: id, timestamp, rule_id, level, "
        "description, groups, mitre, decoder, location, full_log, data_*, fim_*."
    )
    try:
        rows = run_read_query(query)
        if not rows:
            return f"Запит повернув 0 рядків. Виправ запит і повтори. {schema_hint}"
        return (
            "[Результат ad-hoc Cypher | виведи ТІЛЬКИ отримані поля списком без вигадування додаткових сутностей]\n"
            + json.dumps(rows[:25], ensure_ascii=False, default=str)
        )
    except Exception as e:
        return f"Помилка Cypher: {e}\nВиправ запит і повтори. {schema_hint}"


def _format_detail_line(row: dict) -> str:
    props = row.get("props") or {}
    raw = (props.get("full_log") or "").strip().replace("\n", " ")[:220]
    meta = [f"{k}={row[src_k]}" for k, src_k in (("user", "user"), ("src_ip", "src_ip"), ("proc", "process")) if row.get(src_k)]
    shown_vals = {str(row.get("user") or ""), str(row.get("src_ip") or "")}

    extra = []
    for k in sorted(props):
        if k in CORE_ALERT_KEYS or props[k] in (None, ""):
            continue
        label = k[5:] if k.startswith("data_") else (f"fim.{k[4:]}" if k.startswith("fim_") else k)
        val_str = ",".join(map(str, props[k])) if isinstance(props[k], list) else str(props[k])
        if label in ("srcip", "srcuser", "dstuser") and val_str in shown_vals:
            continue
        extra.append(f"{label}={val_str[:100]}")

    parts = [
        f"- {_short_ts(row.get('time'))} | host={row.get('host') or '-'} | "
        f"rule={props.get('rule_id') or '-'} lvl={props.get('level')}: {props.get('description') or props.get('desc') or ''}"
    ]
    if meta:
        parts.append(" ".join(meta))
    if mitre_list := _as_list(props.get("mitre")):
        parts.append("MITRE: " + ",".join(mitre_list))
    if extra:
        parts.append("fields: " + ", ".join(extra[:8]))
    if raw:
        parts.append(f"raw: {raw}")
    return " | ".join(parts)


def _indexer_details_fallback(host: str, rid: str, user: str, ip: str, search: str, lim: int) -> str:
    filters = []
    if host:
        filters.append({"term": {"agent.name": host}})
    if rid:
        rids = [x.strip() for x in rid.split(",") if x.strip()]
        if len(rids) > 1:
            filters.append({"terms": {"rule.id": rids}})
        elif rids:
            filters.append({"term": {"rule.id": rids[0]}})
    if ip:
        filters.append({"bool": {"should": [
            {"term": {"data.srcip": ip}}, {"term": {"data.win.eventdata.ipAddress": ip}},
            {"match_phrase": {"full_log": ip}},
        ], "minimum_should_match": 1}})
    if user:
        filters.append({"bool": {"should": [
            {"term": {"data.srcuser": user}}, {"term": {"data.dstuser": user}},
            {"term": {"data.win.eventdata.targetUserName": user}}, {"match_phrase": {"full_log": user}},
        ], "minimum_should_match": 1}})
    if search:
        filters.append({"bool": {"should": [
            {"match_phrase": {"full_log": search}}, {"match_phrase": {"rule.description": search}},
        ], "minimum_should_match": 1}})
    if USE_TIME_WINDOW and (INDEXER_FROM_TS or INDEXER_TO_TS):
        ts_range = {k: v for k, v in (("gte", INDEXER_FROM_TS), ("lte", INDEXER_TO_TS)) if v}
        filters.append({"range": {"@timestamp": ts_range}})

    try:
        hits = _indexer_query({
            "size": min(max(lim, 1), 10),
            "sort": [{"@timestamp": {"order": "desc"}}],
            "query": {"bool": {"filter": filters, "must_not": [{"term": {"rule.groups": g}} for g in ETL_EXCLUDE_GROUPS]}},
        }).get("hits", {}).get("hits", [])
    except Exception as e:
        return f"Помилка Wazuh Indexer: {e}"

    if not hits:
        return "Детальних записів події не знайдено."
    lines = ["[Джерело: Wazuh Indexer (архів)]"]
    for h in reversed(hits):
        if p := _parse_indexer_hit_for_etl(h):
            lines.append(_format_detail_line({
                "time": p["timestamp"], "host": p["host"], "src_ip": p["src_ip"],
                "user": p["user"], "process": p["process"],
                "props": {
                    "rule_id": p["rule_id"], "level": p["level"], "description": p["description"], "mitre": p["mitre"],
                    "decoder": p["decoder"], "location": p["location"], "full_log": p["full_log"], **p["details"],
                },
            }))
    return "\n".join(lines)


def get_alert_details(
    host_name: str = "", rule_id: str = "", user_name: str = "",
    ip_address: str = "", search_text: str = "", limit: int = 3,
) -> str:
    host, rid, user, ip, search = (
        (host_name or "").strip(),
        str(rule_id).strip() if rule_id is not None else "",
        (user_name or "").strip(),
        (ip_address or "").strip(),
        (search_text or "").strip(),
    )
    lim = min(max(int(limit), 1), 5)

    match_parts, opt_parts, where_parts = ["MATCH (a:Alert)"], [], []
    params: dict = {"limit": lim}
    for val, rel, label, prop, alias in (
        (host, "ON_HOST", "Host", "name", "h"),
        (user, "AS_USER", "User", "name", "u"),
        (ip, "FROM_IP", "IP_Address", "address", "ip"),
    ):
        if val:
            match_parts.append(f"MATCH (a)-[:{rel}]->({alias}:{label} {{{prop}: ${alias}}})")
            params[alias] = val
        else:
            opt_parts.append(f"OPTIONAL MATCH (a)-[:{rel}]->({alias}:{label})")
    opt_parts.append("OPTIONAL MATCH (a)-[:BY_PROCESS]->(p:Process)")

    if rid:
        rids = [x.strip() for x in rid.split(",") if x.strip()]
        if len(rids) > 1:
            where_parts.append("a.rule_id IN $rule_ids")
            params["rule_ids"] = rids
        elif rids:
            where_parts.append("a.rule_id = $rule_id")
            params["rule_id"] = rids[0]
    if search:
        where_parts.append(
            "(toLower(coalesce(a.full_log, '')) CONTAINS toLower($search) "
            "OR toLower(coalesce(a.description, '')) CONTAINS toLower($search))"
        )
        params["search"] = search

    cypher = "\n".join(
        match_parts + (["WHERE " + " AND ".join(where_parts)] if where_parts else []) + opt_parts + [
            "RETURN toString(a.timestamp) AS time, h.name AS host, ip.address AS src_ip, "
            "u.name AS user, p.name AS process, properties(a) AS props "
            "ORDER BY a.timestamp DESC, a.id DESC LIMIT $limit"
        ]
    )
    rows = list(reversed(run_read_query(cypher, params)))
    if rows and any((r.get("props") or {}).get("full_log") for r in rows):
        return "\n".join(["[Джерело: Neo4j (вузол Alert)]"] + [_format_detail_line(r) for r in rows])
    if INDEXER_URL:
        return _indexer_details_fallback(host, rid, user, ip, search, lim)
    if rows:
        return "\n".join(["[Джерело: Neo4j (метадані Alert)]"] + [_format_detail_line(r) for r in rows])
    return "Детальних записів події не знайдено."


# =====================================================================
# 3. ACTIVE RESPONSE (WAZUH API + GUARDRAILS + HUMAN-IN-THE-LOOP)
# =====================================================================

def _get_wazuh_token() -> str:
    now = time.monotonic()
    if _WAZUH_TOKEN_CACHE["token"] and now < _WAZUH_TOKEN_CACHE["expires_at"]:
        return _WAZUH_TOKEN_CACHE["token"]
    resp = http_session.post(
        f"{WAZUH_API_URL}/security/user/authenticate?raw=true",
        auth=(WAZUH_API_USER, WAZUH_API_PASS),
        timeout=10,
    )
    resp.raise_for_status()
    _WAZUH_TOKEN_CACHE.update({"token": resp.text.strip(), "expires_at": now + 600})
    return _WAZUH_TOKEN_CACHE["token"]


def block_ip(host_name: str, ip_address: str) -> str:
    ip_address = (ip_address or "").strip()
    try:
        ipaddress.ip_address(ip_address)
    except ValueError:
        return f"Помилка: '{ip_address}' не є коректною IP-адресою. Перевір точну IPv4-адресу і повтори виклик."
    if ip_address in PROTECTED_IPS:
        return f"ВІДХИЛЕНО: IP {ip_address} у списку захищених адрес."
    if not WAZUH_API_USER or not WAZUH_API_PASS:
        return "Помилка конфігурації: у .env не задано WAZUH_API_USER або WAZUH_API_PASS."

    confirm = input(
        f"\n  [ACTIVE RESPONSE] Виконати {WAZUH_AR_COMMAND} для IP {ip_address} на хості {host_name}? [y/N]: "
    ).strip().lower()
    if confirm != "y":
        return f"Скасовано оператором: IP {ip_address} на хості {host_name} НЕ заблоковано."

    try:
        headers = {"Authorization": f"Bearer {_get_wazuh_token()}", "Content-Type": "application/json"}
        resp = http_session.get(
            f"{WAZUH_API_URL}/agents",
            params={"name": host_name, "select": "id,name,status"},
            headers=headers,
            timeout=10,
        )
        resp.raise_for_status()
        items = resp.json().get("data", {}).get("affected_items", [])
        if not items:
            return f"Помилка: агент '{host_name}' не знайдений у Wazuh."
        if items[0].get("status") != "active":
            return f"Помилка: агент '{host_name}' (ID {items[0]['id']}) не активний."

        ar_resp = http_session.put(
            f"{WAZUH_API_URL}/active-response",
            params={"agents_list": items[0]["id"]},
            headers=headers,
            json={"command": WAZUH_AR_COMMAND, "alert": {"data": {"srcip": ip_address}}},
            timeout=10,
        )
        if not ar_resp.ok:
            return f"Помилка Wazuh Active Response API ({ar_resp.status_code}): {ar_resp.text}"
        return f"УСПІХ: Команду {WAZUH_AR_COMMAND} надіслано на {host_name} (agent_id={items[0]['id']}). IP {ip_address} заблоковано."
    except Exception as e:
        return f"Помилка Wazuh Active Response API: {e}"


# =====================================================================
# 4. СХЕМИ ІНСТРУМЕНТІВ ТА СИСТЕМНИЙ ПРОМПТ
# =====================================================================

def _tool_schema(name: str, desc: str, props: dict | None = None, required: list[str] | None = None) -> dict:
    params = {"type": "object", "properties": props or {}}
    if required:
        params["required"] = required
    return {"type": "function", "function": {"name": name, "description": desc, "parameters": params}}


TOOLS_IMPL = {
    "get_entities_summary": get_entities_summary,
    "get_recent_alerts": get_recent_alerts,
    "get_rules_stats": get_rules_stats,
    "trace_ip_activity": trace_ip_activity,
    "trace_user_activity": trace_user_activity,
    "find_attack_paths": find_attack_paths,
    "run_cypher_readonly": run_cypher_readonly,
    "get_alert_details": get_alert_details,
    "block_ip": block_ip,
}

HYBRID_TOOLS_SCHEMA = [
    _tool_schema(
        "get_entities_summary",
        "Перелік усіх хостів, користувачів та IP у графі Neo4j із кількістю подій та діапазоном рівнів критичності.",
    ),
    _tool_schema(
        "get_recent_alerts",
        "Згруповані події безпеки з Neo4j (час, хост, IP, користувач, rule_id, рівень, опис, MITRE).",
        {
            "min_level": {"type": "integer", "description": "Мінімальний рівень події (за замовчуванням 3)"},
            "limit": {"type": "integer", "description": f"Кількість груп подій (за замовчуванням {DEFAULT_ALERTS_LIMIT})"},
            "sort_by": {"type": "string", "enum": ["time", "level"], "description": "'time' (свіжі) або 'level' (критичні)"},
        },
    ),
    _tool_schema(
        "trace_ip_activity",
        "Хронологія подій для конкретної IP-адреси по всіх хостах.",
        {
            "ip_address": {"type": "string", "description": "Реальна IP-адреса джерела з графа"},
            "limit": {"type": "integer", "description": f"Максимум подій (за замовчуванням {DEFAULT_TRACE_LIMIT})"},
        },
        ["ip_address"],
    ),
    _tool_schema(
        "trace_user_activity",
        "Хронологія подій для конкретного користувача по всіх хостах.",
        {
            "user_name": {"type": "string", "description": "Реальне ім'я користувача з графа"},
            "limit": {"type": "integer", "description": f"Максимум подій (за замовчуванням {DEFAULT_TRACE_LIMIT})"},
        },
        ["user_name"],
    ),
    _tool_schema(
        "find_attack_paths",
        "Структурний обхід графа Neo4j (IP -> Host -> IP -> Host) для пошуку багатохопових переходів між хостами "
        "у хронологічному порядку з перевіркою успішного входу на проміжних хостах. Порожній ip_address повертає всі маршрути >=2 хопів.",
        {
            "ip_address": {"type": "string", "description": "Опціонально: початкова IP-адреса або порожній рядок"},
            "max_hops": {"type": "integer", "description": "Максимум переходів (1..4, за замовчуванням 3)"},
        },
    ),
    _tool_schema(
        "get_rules_stats",
        "Точна статистика спрацювань правил Wazuh за частотою. Викликай ЛИШЕ для статистичних запитів.",
        {
            "host_name": {"type": "string", "description": "Ім'я хоста або порожній рядок для всіх хостів"},
            "limit": {"type": "integer", "description": "Максимум правил (за замовчуванням 10)"},
        },
    ),
    _tool_schema(
        "run_cypher_readonly",
        "Довільний read-only Cypher-запит (MATCH/RETURN) у Neo4j 5, коли спеціалізованих інструментів недостатньо.",
        {"query": {"type": "string", "description": "Cypher-запит тільки для читання"}},
        ["query"],
    ),
    _tool_schema(
        "get_alert_details",
        "Розпарсені поля (data_*, fim_*) та повний лог (full_log) з вузла Alert Neo4j (з резервним пошуком у Wazuh Indexer) "
        "для перевірки команди, URL/payload, зміненого файлу, порту, PID або причини відмови.",
        {
            "host_name": {"type": "string", "description": "Опціонально: ім'я хоста"},
            "rule_id": {"type": "string", "description": "Опціонально: номер правила Wazuh"},
            "user_name": {"type": "string", "description": "Опціонально: ім'я користувача"},
            "ip_address": {"type": "string", "description": "Опціонально: IP-адреса джерела"},
            "search_text": {"type": "string", "description": "Опціонально: підрядок для пошуку в full_log або описі"},
            "limit": {"type": "integer", "description": "Кількість записів (за замовчуванням 3)"},
        },
    ),
]

BLOCK_IP_SCHEMA = _tool_schema(
    "block_ip",
    "Виконує Active Response через Wazuh API (firewall-drop): блокує вказану IP на хості після підтвердження оператора.",
    {
        "host_name": {"type": "string", "description": "Ім'я цільового хоста"},
        "ip_address": {"type": "string", "description": "Реальна IPv4-адреса для блокування"},
    },
    ["host_name", "ip_address"],
)

SYSTEM_PROMPT = """Ти — аналітик SOC, який розслідує інциденти кібербезпеки на основі графової БД Neo4j (з резервним архівом Wazuh Indexer) та за явною командою оператора виконує реагування через Wazuh Active Response.

Методологія розслідування:
1. На Кроці 1 виклич одночасно get_entities_summary та get_recent_alerts(sort_by='level') для огляду хостів, користувачів, IP і найкритичніших подій. НЕ викликай trace_*, find_attack_paths чи get_alert_details до отримання реальних сутностей.
2. На Кроці 2 досліди цільові (згадані у запиті/тригері) або найкритичніші сутності (max_lvl >= 5, уникаючи масових викликів по другорядних сканерах):
   - За наявності подій lvl>=5 ОБОВ'ЯЗКОВО виклич find_attack_paths (для підозрілих IP або з порожнім ip_address), щоб перевірити бічне переміщення між хостами.
   - Разом із find_attack_paths виклич trace_user_activity або trace_ip_activity для підозрілого користувача/IP, щоб отримати точні rule_id і не змішувати події атаки зі сторонніми системними алертами.
   - Викликай get_alert_details ТІЛЬКИ для перевірки конкретних деталей подій із ризиком виконання чи ескалації (sudo, зміна файлів, підозрілий процес, команда, причина відмови) — НЕ викликай його для рутинних помилок SSH. Процитуй точне значення поля та статус виконання/відмови з full_log.
3. Класифікуй події строго за доказами:
   - Легітимна активність (lvl<=3 без попередніх аномалій, включно зі штатними bastion-переходами) — компрометації немає, блокування не потрібне.
   - Невдалі або відхилені спроби (брутфорс без жодного успішного входу, відхилені команди) — це спроба атаки, а НЕ компрометація. НІКОЛИ не називай невдалий брутфорс без успішного входу «підтвердженим інцидентом компрометації».
   - Підтверджений інцидент компрометації — лише за наявності доказів успішного несанкціонованого доступу після аномалій/перебору, зловмисного виконання, зміни критичних файлів або бічного переміщення зі зламаного хоста.  Правило 40112 або 5715 з IP, з якої перед цим були невдалі спроби (5760, 5503, 5557, 2502, 5763), — це УСПІШНИЙ вхід після перебору, тобто компрометація хоста входу, навіть якщо після входу ще надходять невдалі спроби. У такому разі рекомендуй блокувати цю IP на цьому хості.
4. block_ip викликай лише за явною командою оператора. У рекомендаціях зазначай блокування («Блокувати IP <IP> на хості <хост>») ТІЛЬКИ для підтверджених джерел компрометації. Якщо підтвердженої компрометації немає — чітко напиши «Блокування не потрібне».
5. Спирайся виключно на факти з інструментів. Точно копіюй часові мітки (ГГ:ХХ:СС), IP, хости, rule_id й коди MITRE (без пояснень у дужках) — НІКОЛИ не вигадуй номери правил, яких немає у відповідях інструментів.

Пиши грамотною українською мовою без русизмів, без сирого JSON і Markdown-таблиць. Стислий звіт (до 20 рядків, маркованим списком):
- Хронологія ключових подій (точний час, хост, джерело, користувач, правило, результат)
- Висновок (статус: компрометація / невдала спроба / штатна активність; масштаб і напрямок поширення)
- Ідентифікатори MITRE ATT&CK (лише коди з даних; якщо атаки немає — «Не застосовується»)
- Рекомендації щодо реагування (конкретні пари «Блокувати IP <IP> на хості <хост>» або «Блокування не потрібне»).
Виняток: для статистичних чи ad-hoc запитів (get_rules_stats / run_cypher_readonly) дай пряму відповідь списком лише за отриманими полями."""

AR_SYSTEM_PROMPT = (
    "Ти — модуль реагування SOC (Wazuh Active Response). "
    "Виклич block_ip для кожної цілі із запиту оператора або рекомендацій попереднього звіту. "
    "Копіюй IPv4-адресу посимвольно без змін. Якщо block_ip повернув помилку формату IP — виправ адресу й повтори виклик. "
    "Після завершення коротко відзвітуй українською мовою."
)


# =====================================================================
# 5. ОСНОВНИЙ ЦИКЛ РОЗСЛІДУВАННЯ
# =====================================================================

def _field(obj, key, default=0):
    val = obj.get(key, default) if isinstance(obj, dict) else getattr(obj, key, default)
    return default if val is None else val


def _call_llm(messages: list[dict], tools: list[dict] | None, stats: dict) -> tuple[object, float]:
    t0 = time.perf_counter()
    kwargs = {"model": OLLAMA_MODEL, "messages": messages, "options": GENERATION_OPTIONS, **_CHAT_EXTRA_KWARGS}
    if tools:
        kwargs["tools"] = tools
    resp = ollama_client.chat(**kwargs)
    sec = round(time.perf_counter() - t0, 2)
    stats["llm_time"] += sec
    stats["llm_load"] += float(_field(resp, "load_duration", 0)) / 1e9
    p_tok = int(_field(resp, "prompt_eval_count", 0))
    stats["peak_prompt"] = max(stats["peak_prompt"], p_tok)
    stats["prompt_tokens"] += p_tok
    stats["eval_tokens"] += int(_field(resp, "eval_count", 0))
    stats["done_reasons"].append(str(_field(resp, "done_reason", "")))
    return resp, sec


def investigate(
    user_query: str,
    max_steps: int = 6,
    allow_ar: bool = False,
    prior_report: str | None = None,
    scenario: str = "PROD",
    backend_tag: str = "hybrid",
    metrics_path: str = METRICS_FILE,
    quiet: bool = False,
) -> str:
    t_start = time.perf_counter()
    sys_prompt = AR_SYSTEM_PROMPT if allow_ar else SYSTEM_PROMPT
    if prior_report and not allow_ar:
        sys_prompt += (
            "\n\nРЕЖИМ УТОЧНЕННЯ: Попередній звіт уже є в історії. Якщо аналітик просить деталі конкретної події "
            "(наприклад sudo, команда, файл, сирий лог), одразу виклич get_alert_details без повторного get_entities_summary. "
            "Якщо точний rule_id цієї події не вказано в попередньому звіті — НЕ вгадуй rule_id, "
            "а передай search_text (наприклад 'sudo') разом із host_name та user_name. "
            "Дай коротку пряму відповідь (3-5 рядків) без повного шаблону тріажу і НЕ вказуй коди MITRE, яких немає у відповіді інструмента."
        )

    messages = [{"role": "system", "content": sys_prompt}]
    if prior_report:
        if allow_ar:
            messages.append({"role": "assistant", "content": prior_report})
        else:
            messages.append({"role": "user", "content": "Проведи первинне розслідування інциденту."})
            messages.append({"role": "assistant", "content": prior_report[-3500:]})
    messages.append({"role": "user", "content": user_query})

    tools = [BLOCK_IP_SCHEMA] if allow_ar else HYBRID_TOOLS_SCHEMA
    allowed_tools = {t["function"]["name"] for t in tools}
    stats = {"llm_time": 0.0, "llm_load": 0.0, "peak_prompt": 0, "prompt_tokens": 0, "eval_tokens": 0, "done_reasons": []}
    seen_calls, tool_trace = set(), []
    tool_time_sec = duplicate_calls = tool_errors = steps_taken = 0
    forced_final_step = False
    final_answer = None

    for step in range(1, max_steps + 1):
        steps_taken = step
        if not quiet:
            print(f"  [Крок {step}] Запит до {OLLAMA_MODEL} ({backend_tag})...", flush=True)
        try:
            response, step_sec = _call_llm(messages, tools, stats)
        except Exception as e:
            final_answer = f"Помилка зв'язку з Ollama: {e}"
            break

        msg = response["message"]
        messages.append(msg)
        tool_calls = getattr(msg, "tool_calls", None)
        if not tool_calls:
            final_answer = getattr(msg, "content", None) or "Агент не дав текстової відповіді."
            break

        for call in tool_calls:
            fn_name = call.function.name
            fn_args = call.function.arguments or {}
            if isinstance(fn_args, str):
                try:
                    fn_args = json.loads(fn_args)
                except json.JSONDecodeError:
                    fn_args = {}
            fn_args = fn_args if isinstance(fn_args, dict) else {}

            call_key = (fn_name, json.dumps(fn_args, sort_keys=True))
            if call_key in seen_calls:
                duplicate_calls += 1
                messages.append({
                    "role": "tool", "tool_name": fn_name,
                    "content": "Цей інструмент із такими самими аргументами вже викликався. Використай отримані дані.",
                })
                continue
            seen_calls.add(call_key)

            if not quiet:
                print(f"  [Крок {step}] Інструмент: {fn_name}({fn_args})", flush=True)
            fn = TOOLS_IMPL.get(fn_name) if fn_name in allowed_tools else None
            t0 = time.perf_counter()
            try:
                result = fn(**fn_args) if fn else f"Невідомий інструмент: {fn_name}"
            except Exception as e:
                result = f"Помилка: {e}"
            tool_ms = round((time.perf_counter() - t0) * 1000, 2)
            tool_time_sec += tool_ms / 1000.0

            if fn_name == "block_ip" and isinstance(result, str) and "не є коректною IP-адресою" in result:
                if ctx_ips := sorted(set(RE_HAS_IP.findall(f"{prior_report or ''} {user_query}"))):
                    result += f" Коректні IP: {', '.join(ctx_ips)}. Повтори block_ip із точною адресою."

            text_result = result if isinstance(result, str) else json.dumps(result, ensure_ascii=False, default=str)
            if not fn or text_result.startswith(("Помилка", "Невідомий інструмент")):
                tool_errors += 1
            lines_cnt = len(text_result.splitlines())
            if not quiet:
                print(f"    -> рядків: {lines_cnt} | БД: {tool_ms}мс (LLM: {step_sec}с)", flush=True)

            tool_trace.append({
                "step": step, "tool": fn_name, "args": fn_args,
                "time_ms": tool_ms, "result_lines": lines_cnt, "result": text_result,
            })
            messages.append({"role": "tool", "tool_name": fn_name, "content": text_result})

    if final_answer is None:
        forced_final_step = True
        steps_taken += 1
        messages.append({"role": "user", "content": "Ліміт кроків вичерпано. Сформуй фінальну відповідь за зібраними даними."})
        try:
            response, _ = _call_llm(messages, None, stats)
            final_answer = getattr(response["message"], "content", None) or "Агент не дав текстової відповіді."
        except Exception as e:
            final_answer = f"Помилка фіналізації в Ollama: {e}"

    total_sec = round(time.perf_counter() - t_start, 2)
    final_done = stats["done_reasons"][-1] if stats["done_reasons"] else ""
    metrics = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "scenario": scenario,
        "backend": backend_tag,
        "mode": "active_response" if allow_ar else "investigation",
        "model": OLLAMA_MODEL,
        "think": OLLAMA_THINK,
        "options": GENERATION_OPTIONS,
        "query": user_query,
        "steps": steps_taken,
        "forced_final_step": forced_final_step,
        "done_reason": final_done,
        "done_reasons": stats["done_reasons"],
        "ctx_near_limit": stats["peak_prompt"] >= int(0.9 * OLLAMA_NUM_CTX),
        "total_time_sec": total_sec,
        "llm_time_sec": round(stats["llm_time"], 2),
        "tool_time_sec": round(tool_time_sec, 4),
        "llm_load_sec": round(stats["llm_load"], 2),
        "peak_prompt_tokens": stats["peak_prompt"],
        "duplicate_calls": duplicate_calls,
        "tool_errors": tool_errors,
        "prompt_tokens": stats["prompt_tokens"],
        "completion_tokens": stats["eval_tokens"],
        "total_tokens": stats["prompt_tokens"] + stats["eval_tokens"],
        "tool_calls": tool_trace,
        "answer": final_answer,
    }
    with open(metrics_path, "a", encoding="utf-8") as f:
        f.write(json.dumps(metrics, ensure_ascii=False) + "\n")

    if not quiet:
        print(
            f"\n  [Метрики] {backend_tag} | {scenario} | {total_sec}с (БД: {tool_time_sec * 1000:.1f}мс) | "
            f"кроки={steps_taken} | tok={stats['prompt_tokens']}/{stats['eval_tokens']} | "
            f"peak={stats['peak_prompt']} | done={final_done or '-'} -> {metrics_path}"
        )
    return final_answer


# =====================================================================
# 6. РЕЖИМ РЕАЛЬНОГО ЧАСУ (--watch)
# =====================================================================

def _build_trigger_context(high_events: list[dict], lateral_hits: list[dict]) -> tuple[list[str], str]:
    reasons, focus = [], []
    if high_events:
        r_ids = sorted({e["rule_id"] for e in high_events})
        hosts = sorted({e["host"] for e in high_events if e.get("host")})
        ips = sorted({e["src_ip"] for e in high_events if e.get("src_ip")})
        users = sorted({e["user"] for e in high_events if e.get("user")})
        max_l = max(e["level"] for e in high_events)
        reasons.append(f"критичні події (max lvl={max_l}, rules={','.join(r_ids)})")
        if hosts:
            focus.append(f"хости={','.join(hosts)}")
        if ips:
            focus.append(f"src_ip={','.join(ips)}")
        if users:
            focus.append(f"користувачі={','.join(users)}")
        focus.append(f"правила={','.join(r_ids)}")
    if lateral_hits:
        u_list = ", ".join(f"{x['user']}@{x['hosts']}(max_lvl={x['max_lvl']})" for x in lateral_hits)
        reasons.append(f"аномальна активність на кількох хостах ({u_list})")
        focus.append(f"латеральні кандидати={u_list}")
    return reasons, "; ".join(focus)


def run_watch_mode(interval: int, trigger_level: int, metrics_path: str, interactive_ar: bool):
    global USE_TIME_WINDOW
    USE_TIME_WINDOW = False

    cnt, max_ts = _get_neo4j_stats()
    hosts_label = ", ".join(MONITORED_HOSTS) if MONITORED_HOSTS else "усі агенти Wazuh"
    groups_label = ", ".join(sorted(TRIGGER_GROUPS)) if TRIGGER_GROUPS else "-"
    print(
        f"=== SOC AI-Agent REAL-TIME WATCH ({OLLAMA_MODEL}, think={OLLAMA_THINK}) ===\n"
        f"Стан Neo4j:    {cnt} подій (остання: {_short_ts(max_ts)})\n"
        f"Хости:         {hosts_label}\n"
        f"Інтервал ETL:  кожні {interval}с (Wazuh Indexer -> Neo4j + ребра графа)\n"
        f"Тригер:        level >= {trigger_level}, групи [{groups_label}] (lvl>=5) або user на >1 хості (lvl>=5)\n"
        f"Active Resp.:  {'Human-in-the-Loop [y/N]' if interactive_ar else 'тільки звіт'}\n"
        "Для зупинки натисни Ctrl+C.\n",
        flush=True,
    )

    try:
        while True:
            now_str = datetime.now().strftime("%H:%M:%S")
            try:
                new_events = sync_indexer_to_neo4j()
            except Exception as e:
                print(f"[{now_str}] [!] Помилка синхронізації ETL: {e}", flush=True)
                time.sleep(interval)
                continue

            if new_events:
                print(f"[{now_str}] [ETL] Додано нових подій у Neo4j: {len(new_events)}", flush=True)
                high_events = [
                    e for e in new_events
                    if e["level"] >= trigger_level
                    or (e["level"] >= 5 and bool(TRIGGER_GROUPS.intersection(e.get("groups") or [])))
                    or (e["rule_id"] in TRIGGER_RULES)
                ]
                lateral_hits = check_lateral_candidates({e["user"] for e in new_events if e.get("user")})

                if high_events or lateral_hits:
                    reasons, focus_str = _build_trigger_context(high_events, lateral_hits)
                    print(f"\n[{now_str}] [АЛЕРТ] Спрацював тригер: {'; '.join(reasons)}", flush=True)
                    auto_query = (
                        f"Спрацював тригер реального часу: {'; '.join(reasons)}. "
                        f"Фокус перевірки: {focus_str}. "
                        "Проведи тріаж цієї активності: виклич get_recent_alerts(min_level=3, sort_by='level'), "
                        "перевір маршрути від IP із фокусу (find_attack_paths з ip_address цієї IP; порожній — лише якщо IP у фокусі немає), "
                        "хронологію підозрілих користувачів (trace_user_activity) та деталі критичних подій (get_alert_details) "
                        "і надай рекомендації щодо реагування."
                    )
                    report = investigate(auto_query, scenario="WATCH_RT", backend_tag="hybrid", metrics_path=metrics_path)
                    print("\n--- ЗВІТ REAL-TIME РОЗСЛІДУВАННЯ ---\n" + report + "\n------------------------------------\n", flush=True)

                    if interactive_ar and not report.startswith("Помилка"):
                        rec_text, cand_ips = extract_ar_candidates(report)
                        if cand_ips:
                            ans = input(
                                f"  [WATCH] Рекомендовано блокування IP ({', '.join(cand_ips)}). "
                                "Перейти до Active Response зараз? [y/N]: "
                            ).strip().lower()
                            if ans == "y":
                                ar_out = investigate(
                                    "Підтверджую блокування всіх рекомендованих IP-адрес зі звіту.",
                                    allow_ar=True,
                                    prior_report="Рекомендації зі звіту:\n" + rec_text,
                                    scenario="WATCH_RT",
                                    backend_tag="hybrid",
                                    metrics_path=metrics_path,
                                )
                                print("\n" + ar_out + "\n", flush=True)
            time.sleep(interval)
    except KeyboardInterrupt:
        print("\n[WATCH] Моніторинг зупинено оператором.")


# =====================================================================
# 7. CLI ТОЧКА ВХОДУ
# =====================================================================

def main():
    global USE_TIME_WINDOW

    parser = argparse.ArgumentParser(description="Універсальний SOC AI-Agent (Neo4j + Wazuh Indexer + Active Response)")
    parser.add_argument("--watch", action="store_true", help="Моніторинг реального часу (ETL + автотригер)")
    parser.add_argument("--interval", type=int, default=15, help="Інтервал опитування Indexer у --watch (сек)")
    parser.add_argument("--trigger-level", type=int, default=10, help="Поріг rule.level для автозапуску")
    parser.add_argument("--no-ar-prompt", action="store_true", help="У --watch не питати про Active Response")
    parser.add_argument("--sync-only", action="store_true", help="Одноразова синхронізація Indexer -> Neo4j + ребра графа")
    parser.add_argument("--query", help="Одноразовий або пакетний запит без інтерактивного чату")
    parser.add_argument("--runs", type=int, default=1, help="Кількість прогонів для --query")
    parser.add_argument("--scenario", default="PROD", help="Мітка сценарію для JSONL")
    parser.add_argument("--metrics", default=METRICS_FILE, help="Файл метрик JSONL")
    parser.add_argument("--no-window", action="store_true", help="Ігнорувати INDEXER_FROM_TS/TO_TS із .env")
    args = parser.parse_args()

    if args.no_window:
        USE_TIME_WINDOW = False

    try:
        if args.sync_only:
            added = sync_indexer_to_neo4j(refresh=False)
            topo = refresh_attack_graph()
            print(
                f"[ETL] Синхронізацію завершено ({INDEXER_INDEX}). Додано нових подій у Neo4j: {len(added)} | "
                f"Ребра графа: HAS_IP={topo['has_ip']}, ACCESSED={topo['accessed']}"
            )
            return

        if args.watch:
            run_watch_mode(args.interval, args.trigger_level, args.metrics, interactive_ar=not args.no_ar_prompt)
            return

        if args.query:
            for i in range(1, args.runs + 1):
                print(f"\n=== Прогін {i}/{args.runs} ({args.scenario}) ===", flush=True)
                print("\n" + investigate(args.query, scenario=args.scenario, metrics_path=args.metrics) + "\n")
            return

        print(
            f"SOC AI-Agent запущено (модель: {OLLAMA_MODEL} | Neo4j + Indexer archive | лог: {args.metrics}).\n"
            "Команди: запит аналітика | 'sync' (нові події) | 'new' (новий контекст) | 'блокуй ...' (AR) | 'exit'\n"
        )
        ar_recommendations, last_report = [], None
        while True:
            q = input("SOC> ").strip()
            if not q or q.lower() in ("exit", "quit"):
                break
            if q.lower() == "sync":
                added = sync_indexer_to_neo4j(refresh=False)
                topo = refresh_attack_graph()
                print(
                    f"\n[ETL] Додано нових подій у Neo4j: {len(added)} | "
                    f"Ребра графа: HAS_IP={topo['has_ip']}, ACCESSED={topo['accessed']}\n"
                )
                continue
            if q.lower() in ("new", "reset"):
                last_report = None
                ar_recommendations.clear()
                print("\nКонтекст сесії очищено.\n")
                continue

            if AR_COMMAND.match(q):
                if not ar_recommendations and not last_report and not RE_HAS_IP.search(q):
                    print("\nСпочатку проведіть розслідування: немає звіту з рекомендаціями.\n")
                    continue
                prior_ctx = (
                    "Рекомендації щодо реагування з попередніх розслідувань:\n" + "\n".join(ar_recommendations)
                    if ar_recommendations
                    else last_report
                )
                answer = investigate(q, allow_ar=True, prior_report=prior_ctx, scenario=args.scenario, metrics_path=args.metrics)
            else:
                answer = investigate(q, prior_report=last_report, scenario=args.scenario, metrics_path=args.metrics)
                if not answer.startswith("Помилка"):
                    rec_text, cand_ips = extract_ar_candidates(answer)
                    if cand_ips and rec_text not in ar_recommendations:
                        ar_recommendations.append(rec_text)
                    last_report = (
                        f"{last_report}\n\n[Уточнення: {q}]\n{answer}"[-3500:]
                        if last_report and len(answer) < 1200
                        else answer[-3500:]
                    )
            print("\n" + answer + "\n")
    finally:
        http_session.close()
        driver.close()


if __name__ == "__main__":
    main()