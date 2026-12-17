import argparse
import ipaddress
import json
import os
import re
import time
from datetime import datetime, timezone

import ollama
import requests
import urllib3
from dotenv import load_dotenv
from neo4j import GraphDatabase

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
load_dotenv()

NEO4J_URI = os.getenv("NEO4J_URI")
NEO4J_AUTH = (os.getenv("NEO4J_USER"), os.getenv("NEO4J_PASS"))
INDEXER_URL = (os.getenv("WAZUH_INDEXER_URL") or "").rstrip("/")
INDEXER_AUTH = (os.getenv("INDEXER_USER"), os.getenv("INDEXER_PASS"))
INDEXER_INDEX = os.getenv("INDEXER_INDEX", "wazuh-alerts-*")
INDEXER_FROM_TS = os.getenv("INDEXER_FROM_TS")
INDEXER_TO_TS = os.getenv("INDEXER_TO_TS")

OLLAMA_MODEL = os.getenv("OLLAMA_MODEL", "qwen3:4b-instruct-2507-q4_K_M")
OLLAMA_NUM_CTX = int(os.getenv("OLLAMA_NUM_CTX", "8192"))
_THINK_ENV = os.getenv("OLLAMA_THINK", "").strip().lower()
OLLAMA_THINK = False if _THINK_ENV in ("0", "false", "no") else (True if _THINK_ENV in ("1", "true", "yes") else None)
_CHAT_EXTRA_KWARGS = {"think": OLLAMA_THINK} if OLLAMA_THINK is not None else {}
METRICS_FILE = os.getenv("BENCH_METRICS_FILE", "experiment_metrics_v4.jsonl")
# Серія 2 (16.12.2026): змінено лише системний промпт розслідування (п. 3, 4 і формат висновку/рекомендацій),
# однаково для graph та indexer. Серія 1 = промпт "v1".
PROMPT_VERSION = "v2"

WAZUH_API_URL = os.getenv("WAZUH_API_URL", "https://127.0.0.1:55000").rstrip("/")
WAZUH_API_USER = os.getenv("WAZUH_API_USER")
WAZUH_API_PASS = os.getenv("WAZUH_API_PASS")
WAZUH_AR_COMMAND = os.getenv("WAZUH_AR_COMMAND", "!firewall-drop")

PROTECTED_IPS = {
    ip.strip() for ip in os.getenv("PROTECTED_IPS", "127.0.0.1").split(",") if ip.strip()
} | {"127.0.0.1"}

MONITORED_HOSTS = [
    h.strip() for h in os.getenv("MONITORED_HOSTS", "").split(",") if h.strip()
]
ETL_MIN_LEVEL = int(os.getenv("ETL_MIN_LEVEL", "5"))
ETL_INCLUDE_GROUPS = [
    g.strip()
    for g in os.getenv("ETL_INCLUDE_GROUPS", "authentication_success,sudo,attack,exploit").split(",")
    if g.strip()
]
ETL_EXCLUDE_GROUPS = [
    g.strip() for g in os.getenv("ETL_EXCLUDE_GROUPS", "rootcheck").split(",") if g.strip()
]

DEFAULT_ALERTS_LIMIT = 10
DEFAULT_TRACE_LIMIT = 20
DEFAULT_MAX_STEPS = 8
MAX_FULL_LOG_LEN = int(os.getenv("MAX_FULL_LOG_LEN", "1024"))
MAX_PROP_VAL_LEN = 256
MAX_DYNAMIC_PROPS = 30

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
RE_SRC_IP = re.compile(r"(?:from|rhost=|src=|client\s+)\s*(\d{1,3}(?:\.\d{1,3}){3})", re.IGNORECASE)
RE_USER = re.compile(r"(?:for (?:invalid user )?|user=)([A-Za-z0-9._-]+)", re.IGNORECASE)
RE_SAFE_KEY = re.compile(r"[^a-zA-Z0-9_]+")

CORE_ALERT_KEYS = {
    "id", "timestamp", "rule_id", "level", "description", "desc",
    "groups", "mitre", "decoder", "location", "full_log", "_just_created",
}


def close_clients():
    http_session.close()
    driver.close()


def _clean_str(value) -> str | None:
    if value is None:
        return None
    text = str(value).strip()
    return text if text else None


def _get_nested(obj: dict, *paths):
    for path in paths:
        cur = obj
        for key in path:
            if not isinstance(cur, dict):
                cur = None
                break
            cur = cur.get(key)
        val = _clean_str(cur)
        if val:
            return val
    return None


def _flatten_props(obj, prefix: str, out: dict, depth: int = 0):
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
            s = val.strip().replace("\n", " ")
            if s:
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


def run_read_query(cypher: str, params: dict | None = None):
    with driver.session() as session:
        return session.execute_read(
            lambda tx: [record.data() for record in tx.run(cypher, params or {})]
        )


def _short_ts(ts: str | None) -> str:
    return ts[:19].replace("T", " ") if ts else "-"


def _is_subpath(short_sig: tuple, long_sig: tuple) -> bool:
    m = len(short_sig)
    if m > len(long_sig):
        return False
    return any(long_sig[i : i + m] == short_sig for i in range(len(long_sig) - m + 1))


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
                "key": key,
                "start": ts,
                "end": ts,
                "count": 1,
                "host": r.get("host") or "-",
                "src_ip": r.get("src_ip") or "-",
                "user": r.get("user") or "-",
                "rule_id": r.get("rule_id") or "-",
                "level": r.get("level"),
                "desc": r.get("desc") or "",
                "mitre": r.get("mitre") or [],
            })

    lines = []
    max_lvl = max((int(r.get("level") or 0) for r in rows), default=0)
    if max_lvl <= 3:
        lines.append(
            "[Фактичний підсумок: 0 подій рівня >=5 — зафіксовано лише інформаційні події (lvl<=3); "
            "теги MITRE у низькорівневих правилах є стандартною класифікацією Wazuh і самі по собі "
            "не підтверджують компрометацію]"
        )

    for g in grouped:
        time_str = g["start"] if g["start"] == g["end"] else f"{g['start']}..{g['end'][11:]}"
        cnt_str = f" (x{g['count']})" if g["count"] > 1 else ""
        mitre_list = g["mitre"] if isinstance(g["mitre"], list) else ([g["mitre"]] if g["mitre"] else [])
        mitre_str = f" | MITRE: {','.join(mitre_list)}" if (mitre_list and max_lvl > 3) else ""
        lines.append(
            f"- {time_str} | host={g['host']} | src_ip={g['src_ip']} | user={g['user']} | "
            f"rule={g['rule_id']} lvl={g['level']}{cnt_str}: {g['desc']}{mitre_str}"
        )
    return "\n".join(lines)


def _format_detail_line(row: dict) -> str:
    props = row.get("props") or {}
    rid = props.get("rule_id") or "-"
    lvl = props.get("level")
    desc = props.get("description") or props.get("desc") or ""
    raw = (props.get("full_log") or "").strip().replace("\n", " ")[:220]

    meta = []
    if row.get("user"):
        meta.append(f"user={row['user']}")
    if row.get("src_ip"):
        meta.append(f"src_ip={row['src_ip']}")
    if row.get("process"):
        meta.append(f"proc={row['process']}")

    shown_vals = {str(row.get("user") or ""), str(row.get("src_ip") or "")}
    extra_fields = []
    for k in sorted(props.keys()):
        if k in CORE_ALERT_KEYS:
            continue
        v = props[k]
        if v is None or v == "":
            continue
        label = k[5:] if k.startswith("data_") else (f"fim.{k[4:]}" if k.startswith("fim_") else k)
        val_str = ",".join(map(str, v)) if isinstance(v, list) else str(v)
        if label in ("srcip", "srcuser", "dstuser") and val_str in shown_vals:
            continue
        extra_fields.append(f"{label}={val_str[:100]}")

    meta_str = (" | " + " ".join(meta)) if meta else ""
    fields_str = (" | fields: " + ", ".join(extra_fields[:8])) if extra_fields else ""
    raw_str = f" | raw: {raw}" if raw else ""

    return (
        f"- {_short_ts(row.get('time'))} | host={row.get('host') or '-'} | "
        f"rule={rid} lvl={lvl}: {desc}{meta_str}{fields_str}{raw_str}"
    )


# =====================================================================
# 1. БЕКЕНД GRAPH (ЗБАГАЧЕНИЙ NEO4J + БАГАТОХОПОВИЙ ОБХІД ГРАФА)
# =====================================================================

def get_entities_summary() -> str:
    users_cypher = """
    MATCH (u:User)<-[:AS_USER]-(a:Alert)
    OPTIONAL MATCH (a)-[:ON_HOST]->(h:Host)
    OPTIONAL MATCH (a)-[:FROM_IP]->(ip:IP_Address)
    RETURN u.name AS user,
           collect(DISTINCT h.name) AS hosts,
           collect(DISTINCT ip.address) AS src_ips,
           count(a) AS total_alerts,
           min(a.level) AS min_lvl,
           max(a.level) AS max_lvl
    ORDER BY max_lvl DESC, total_alerts DESC, user ASC
    """
    ips_cypher = """
    MATCH (ip:IP_Address)<-[:FROM_IP]-(a:Alert)
    OPTIONAL MATCH (a)-[:ON_HOST]->(h:Host)
    OPTIONAL MATCH (a)-[:AS_USER]->(u:User)
    RETURN ip.address AS ip,
           collect(DISTINCT h.name) AS hosts,
           collect(DISTINCT u.name) AS users,
           count(a) AS total_alerts,
           min(a.level) AS min_lvl,
           max(a.level) AS max_lvl
    ORDER BY max_lvl DESC, total_alerts DESC, ip ASC
    """
    hosts_cypher = "MATCH (h:Host) RETURN h.name AS name, h.ip AS ip ORDER BY h.name ASC"

    with driver.session() as session:
        hosts = session.execute_read(lambda tx: [r.data() for r in tx.run(hosts_cypher)])
        users = session.execute_read(lambda tx: [r.data() for r in tx.run(users_cypher)])
        ips = session.execute_read(lambda tx: [r.data() for r in tx.run(ips_cypher)])

    out = ["Хости в інфраструктурі:"]
    for h in hosts:
        out.append(f"- host={h['name']} | ip={h.get('ip') or '-'}")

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


def get_recent_alerts(
    min_level: int = 3,
    limit: int = DEFAULT_ALERTS_LIMIT,
    sort_by: str = "time",
) -> str:
    tie = "coalesce(host, '') DESC, coalesce(src_ip, '') DESC, coalesce(user, '') DESC, coalesce(rule_id, '') DESC"
    order_clause = (
        f"ORDER BY level DESC, last_seen DESC, {tie}"
        if str(sort_by or "time").strip().lower() == "level"
        else f"ORDER BY last_seen DESC, level DESC, {tie}"
    )
    cypher = f"""
    MATCH (a:Alert)
    WHERE a.level >= $min_level
    OPTIONAL MATCH (a)-[:ON_HOST]->(h:Host)
    OPTIONAL MATCH (a)-[:FROM_IP]->(ip:IP_Address)
    OPTIONAL MATCH (a)-[:AS_USER]->(u:User)
    WITH h.name AS host, ip.address AS src_ip, u.name AS user,
         a.rule_id AS rule_id, a.level AS level, a.description AS desc, a.mitre AS mitre,
         count(a) AS cnt, toString(max(a.timestamp)) AS last_seen
    RETURN last_seen, host, src_ip, user, rule_id, level, desc, mitre, cnt
    {order_clause}
    LIMIT $limit
    """
    rows = run_read_query(cypher, {"min_level": int(min_level), "limit": int(limit)})
    if not rows:
        return "Подій із таким рівнем не знайдено."
    lines = []
    for r in rows:
        mitre_val = r.get("mitre")
        mitre_list = mitre_val if isinstance(mitre_val, list) else ([mitre_val] if mitre_val else [])
        mitre_str = f" | MITRE: {','.join(mitre_list)}" if mitre_list else ""
        lines.append(
            f"- {_short_ts(r['last_seen'])} | host={r['host'] or '-'} | src_ip={r['src_ip'] or '-'} | "
            f"user={r['user'] or '-'} | rule={r['rule_id']} lvl={r['level']} (x{r['cnt']}): {r['desc']}{mitre_str}"
        )
    return "\n".join(lines)


def trace_ip_activity(ip_address: str, limit: int = DEFAULT_TRACE_LIMIT) -> str:
    cypher = """
    MATCH (a:Alert)-[:FROM_IP]->(ip:IP_Address {address: $ip})
    OPTIONAL MATCH (a)-[:ON_HOST]->(h:Host)
    OPTIONAL MATCH (a)-[:AS_USER]->(u:User)
    RETURN toString(a.timestamp) AS time, h.name AS host, ip.address AS src_ip, u.name AS user,
           a.rule_id AS rule_id, a.level AS level, a.description AS desc, a.mitre AS mitre
    ORDER BY a.timestamp DESC, a.id DESC
    LIMIT $limit
    """
    rows = list(reversed(run_read_query(cypher, {"ip": ip_address, "limit": int(limit)})))
    return _format_timeline(rows)


def trace_user_activity(user_name: str, limit: int = DEFAULT_TRACE_LIMIT) -> str:
    cypher = """
    MATCH (a:Alert)-[:AS_USER]->(u:User {name: $user})
    OPTIONAL MATCH (a)-[:ON_HOST]->(h:Host)
    OPTIONAL MATCH (a)-[:FROM_IP]->(ip:IP_Address)
    RETURN toString(a.timestamp) AS time, h.name AS host, ip.address AS src_ip, u.name AS user,
           a.rule_id AS rule_id, a.level AS level, a.description AS desc, a.mitre AS mitre
    ORDER BY a.timestamp DESC, a.id DESC
    LIMIT $limit
    """
    rows = list(reversed(run_read_query(cypher, {"user": user_name, "limit": int(limit)})))
    return _format_timeline(rows)


def find_attack_paths(ip_address: str = "", max_hops: int = 3) -> str:
    """Структурний багатохоповий обхід графа IP -> Host -> IP -> Host із перевіркою
    часової послідовності, успішного входу на проміжних хостах та відсутності циклів.
    Поширення простежується після будь-якого попереднього аномального хопу (lvl>=5)
    або за спільним користувачем, із нейтральним маркуванням інформаційних та змішаних маршрутів.
    """
    ip = (ip_address or "").strip()
    if ip:
        hops_lim = min(max(int(max_hops), 1), 4)
        min_depth = 1
        max_depth = 2 * hops_lim - 1
        match_head = f"MATCH p = (src:IP_Address {{address: $ip}})-[:ACCESSED|HAS_IP*{min_depth}..{max_depth}]->(:Host)"
        min_hops_clause = "size(hops) >= 1"
        params = {"ip": ip}
    else:
        hops_lim = min(max(int(max_hops), 2), 4)
        min_depth = 3  # >= 2 хопи: IP-[:ACCESSED]->Host-[:HAS_IP]->IP-[:ACCESSED]->Host
        max_depth = 2 * hops_lim - 1
        match_head = f"MATCH p = (src:IP_Address)-[:ACCESSED|HAS_IP*{min_depth}..{max_depth}]->(:Host)"
        min_hops_clause = "size(hops) >= 2"
        params = {}

    cypher = f"""
    {match_head}
    WHERE all(n IN nodes(p) WHERE size([x IN nodes(p) WHERE x = n]) = 1)
    WITH p, [r IN relationships(p) WHERE type(r) = 'ACCESSED'] AS hops
    WHERE {min_hops_clause}
      AND all(i IN range(0, size(hops) - 2)
              WHERE hops[i].first_success IS NOT NULL
                AND hops[i + 1].last_seen >= hops[i].first_success
                AND (any(j IN range(0, i) WHERE coalesce(hops[j].max_level, 0) >= 5)
                     OR size([u IN coalesce(hops[i].users, [])
                              WHERE u IN coalesce(hops[i + 1].users, [])]) > 0))
    RETURN [r IN hops | {{
        ip: startNode(r).address,
        host: endNode(r).name,
        first: toString(r.first_seen),
        last: toString(r.last_seen),
        alerts: r.alerts,
        lvl: coalesce(r.max_level, 0),
        users: coalesce(r.users, []),
        ok: toString(r.first_success)
    }}] AS steps,
    size(hops) AS n
    ORDER BY n DESC
    LIMIT 50
    """
    rows = run_read_query(cypher, params)
    if not rows:
        if ip:
            return f"Маршрутів переходів від IP {ip} не знайдено."
        return "Багатохопових маршрутів переходів (>=2 хопів) у графі не виявлено."

    # 1. Дедуплікація підшляхів у порядку спадання довжини (довший маршрут поглинає фрагменти)
    kept = []
    kept_sigs = []
    for r in rows:
        sig = tuple((s["ip"], s["host"]) for s in r["steps"])
        if any(_is_subpath(sig, k) for k in kept_sigs):
            continue
        kept.append(r)
        kept_sigs.append(sig)

    # 2. Пріоритет виводу: маршрути з аномальним входом (lvl>=5) вище за чисті/змішані
    kept.sort(
        key=lambda r: (
            1 if int(r["steps"][0].get("lvl") or 0) >= 5 else 0,
            max((int(s.get("lvl") or 0) for s in r["steps"]), default=0),
            r["n"],
        ),
        reverse=True,
    )
    kept = kept[:5]

    out = []
    for r in kept:
        steps = r["steps"]
        parts = []
        for s in steps:
            first_s = _short_ts(s["first"])
            last_s = _short_ts(s["last"])
            span = first_s if first_s == last_s else f"{first_s}..{last_s[11:]}"
            users_s = ",".join(sorted(s["users"])) or "-"
            ok_s = _short_ts(s["ok"]) if s["ok"] else "немає"
            parts.append(
                f"{s['ip']} => {s['host']} ({span}, алертів {s['alerts']}, макс. lvl {s['lvl']}, "
                f"користувачі: {users_s}, перший успішний вхід: {ok_s})"
            )

        entry_lvl = int(steps[0].get("lvl") or 0)
        max_path_lvl = max((int(s.get("lvl") or 0) for s in steps), default=0)
        if max_path_lvl <= 3:
            note = (
                " | [лише інформаційні події lvl<=3 на всьому маршруті — ознак аномалій не зафіксовано, "
                "ймовірний штатний bastion-перехід]"
            )
        elif entry_lvl <= 3:
            note = (
                " | [початковий хоп має lvl<=3 без аномалій; аномалії на наступних хопах можуть належати "
                "іншій сесії на спільному хості — перевір через trace_ip_activity/trace_user_activity]"
            )
        else:
            note = ""

        out.append(f"- [{r['n']} хоп.] " + " -> ".join(parts) + note)
    return "\n".join(out)


def get_alert_details(
    host_name: str = "",
    rule_id: str = "",
    user_name: str = "",
    ip_address: str = "",
    search_text: str = "",
    limit: int = 3,
) -> str:
    """Читає розпарсені властивості (data_*, fim_*) та full_log напряму з вузлів :Alert у Neo4j."""
    host = (host_name or "").strip()
    rid = (str(rule_id).strip() if rule_id is not None else "")
    user = (user_name or "").strip()
    ip = (ip_address or "").strip()
    search = (search_text or "").strip()
    lim = min(max(int(limit), 1), 5)

    match_parts = ["MATCH (a:Alert)"]
    opt_parts = []
    where_parts = []
    params: dict = {"limit": lim}

    if host:
        match_parts.append("MATCH (a)-[:ON_HOST]->(h:Host {name: $host})")
        params["host"] = host
    else:
        opt_parts.append("OPTIONAL MATCH (a)-[:ON_HOST]->(h:Host)")

    if user:
        match_parts.append("MATCH (a)-[:AS_USER]->(u:User {name: $user})")
        params["user"] = user
    else:
        opt_parts.append("OPTIONAL MATCH (a)-[:AS_USER]->(u:User)")

    if ip:
        match_parts.append("MATCH (a)-[:FROM_IP]->(ip:IP_Address {address: $ip})")
        params["ip"] = ip
    else:
        opt_parts.append("OPTIONAL MATCH (a)-[:FROM_IP]->(ip:IP_Address)")

    opt_parts.append("OPTIONAL MATCH (a)-[:BY_PROCESS]->(p:Process)")

    if rid:
        where_parts.append("a.rule_id = $rule_id")
        params["rule_id"] = rid
    if search:
        where_parts.append(
            "(toLower(coalesce(a.full_log, '')) CONTAINS toLower($search) "
            "OR toLower(coalesce(a.description, '')) CONTAINS toLower($search))"
        )
        params["search"] = search

    where_clause = ("WHERE " + " AND ".join(where_parts)) if where_parts else ""
    cypher = "\n".join(match_parts + ([where_clause] if where_clause else []) + opt_parts + [
        """RETURN toString(a.timestamp) AS time,
                  h.name AS host,
                  ip.address AS src_ip,
                  u.name AS user,
                  p.name AS process,
                  properties(a) AS props
           ORDER BY a.timestamp DESC, a.id DESC
           LIMIT $limit""",
    ])

    rows = list(reversed(run_read_query(cypher, params)))
    if not rows:
        return "Детальних записів події не знайдено."

    lines = ["[Джерело: Neo4j (вузол Alert)]"]
    for r in rows:
        lines.append(_format_detail_line(r))
    return "\n".join(lines)


# =====================================================================
# 2. БЕКЕНД INDEXER (БАЗОВИЙ WAZUH INDEXER — ПЛОСКІ ДОКУМЕНТИ)
# =====================================================================

def _indexer_query(body: dict) -> dict:
    if not INDEXER_URL:
        raise RuntimeError("У .env не задано WAZUH_INDEXER_URL.")
    body = {**body, "collapse": {"field": "id"}}
    resp = http_session.post(
        f"{INDEXER_URL}/{INDEXER_INDEX}/_search",
        auth=INDEXER_AUTH,
        json=body,
        timeout=60,
    )
    resp.raise_for_status()
    return resp.json()


def _etl_bool(extra_filters: list | None = None, min_level: int | None = None) -> dict:
    """Відтворює точний зріз даних, який синхронізується в Neo4j, для чесного A/B-порівняння."""
    filters = list(extra_filters or [])
    if MONITORED_HOSTS:
        filters.append({"terms": {"agent.name": MONITORED_HOSTS}})
    if INDEXER_FROM_TS or INDEXER_TO_TS:
        ts_range = {}
        if INDEXER_FROM_TS:
            ts_range["gte"] = INDEXER_FROM_TS
        if INDEXER_TO_TS:
            ts_range["lte"] = INDEXER_TO_TS
        filters.append({"range": {"@timestamp": ts_range}})
    if min_level is not None:
        filters.append({"range": {"rule.level": {"gte": int(min_level)}}})

    should_clauses = [{"range": {"rule.level": {"gte": ETL_MIN_LEVEL}}}]
    for g in ETL_INCLUDE_GROUPS:
        should_clauses.append({"term": {"rule.groups": g}})
    must_not_clauses = [{"term": {"rule.groups": g}} for g in ETL_EXCLUDE_GROUPS]

    return {
        "filter": filters,
        "should": should_clauses,
        "minimum_should_match": 1,
        "must_not": must_not_clauses,
    }


def _parse_indexer_hit(hit: dict) -> dict:
    src = hit.get("_source", {})
    rule = src.get("rule", {}) or {}
    agent = src.get("agent", {}) or {}
    full_log_raw = (src.get("full_log") or "").strip().replace("\n", " ")
    full_log = full_log_raw[:MAX_FULL_LOG_LEN] if full_log_raw else None

    src_ip = _get_nested(
        src,
        ("data", "srcip"),
        ("data", "win", "eventdata", "ipAddress"),
        ("data", "aws", "sourceIPAddress"),
        ("data", "src_ip"),
    )
    if not src_ip and full_log_raw:
        m = RE_SRC_IP.search(full_log_raw)
        src_ip = m.group(1) if m else None

    user_name = _get_nested(
        src,
        ("data", "srcuser"),
        ("data", "dstuser"),
        ("data", "win", "eventdata", "targetUserName"),
        ("data", "win", "eventdata", "subjectUserName"),
        ("data", "audit", "euid"),
        ("data", "aws", "userIdentity", "userName"),
    )
    if not user_name and full_log_raw:
        m = RE_USER.search(full_log_raw)
        user_name = m.group(1) if m else None

    proc_name = _get_nested(
        src,
        ("predecoder", "program_name"),
        ("data", "audit", "exe"),
        ("data", "win", "eventdata", "image"),
        ("decoder", "name"),
    )

    mitre_ids = (rule.get("mitre") or {}).get("id") or []
    if isinstance(mitre_ids, str):
        mitre_ids = [mitre_ids]

    details: dict = {}
    _flatten_props(src.get("data"), "data", details)
    _flatten_props(src.get("syscheck"), "fim", details)

    return {
        "id": _clean_str(src.get("id") or hit.get("_id")) or "",
        "time": _clean_str(src.get("@timestamp")),
        "host": _clean_str(agent.get("name")),
        "host_ip": _clean_str(agent.get("ip")),
        "src_ip": src_ip,
        "user": user_name,
        "process": proc_name,
        "rule_id": _clean_str(rule.get("id")) or "-",
        "level": int(rule.get("level", 0) or 0),
        "desc": rule.get("description") or "",
        "mitre": list(mitre_ids),
        "decoder": _get_nested(src, ("decoder", "name")),
        "location": _clean_str(src.get("location")),
        "full_log": full_log,
        "details": details,
    }


def indexer_entities_summary() -> str:
    try:
        hits = _indexer_query({"size": 5000, "query": {"bool": _etl_bool()}}).get("hits", {}).get("hits", [])
    except Exception as e:
        return f"Помилка Wazuh Indexer: {e}"

    hosts, users, ips = {}, {}, {}
    for h in hits:
        r = _parse_indexer_hit(h)
        if r["host"]:
            hosts.setdefault(r["host"], r["host_ip"])
        for key, store, other in ((r["user"], users, "src_ips"), (r["src_ip"], ips, "users")):
            if not key:
                continue
            e = store.setdefault(key, {"hosts": set(), other: set(), "alerts": 0, "min": 99, "max": 0})
            e["alerts"] += 1
            e["min"] = min(e["min"], r["level"])
            e["max"] = max(e["max"], r["level"])
            if r["host"]:
                e["hosts"].add(r["host"])
            val = r["src_ip"] if other == "src_ips" else r["user"]
            if val:
                e[other].add(val)

    order = lambda d: sorted(d.items(), key=lambda kv: (-kv[1]["max"], -kv[1]["alerts"], kv[0]))
    out = ["Хости в інфраструктурі:"] + [f"- host={n} | ip={ip or '-'}" for n, ip in sorted(hosts.items())]

    out.append("\nКористувачі в індексі:")
    for u, e in order(users):
        tag = " | [лише інформаційні події lvl<=3, без аномалій]" if e["max"] <= 3 else ""
        out.append(
            f"- user={u} | hosts={sorted(e['hosts'])} | src_ips={sorted(e['src_ips'])} | "
            f"alerts={e['alerts']} | level={e['min']}..{e['max']}{tag}"
        )

    out.append("\nIP-адреси джерел в індексі:")
    for ip, e in order(ips):
        tag = " | [лише інформаційні події lvl<=3, без аномалій]" if e["max"] <= 3 else ""
        out.append(
            f"- ip={ip} | hosts={sorted(e['hosts'])} | users={sorted(e['users'])} | "
            f"alerts={e['alerts']} | level={e['min']}..{e['max']}{tag}"
        )
    return "\n".join(out)


def indexer_recent_alerts(
    min_level: int = 3,
    limit: int = DEFAULT_ALERTS_LIMIT,
    sort_by: str = "time",
) -> str:
    try:
        hits = _indexer_query({
            "size": 5000,
            "query": {"bool": _etl_bool(min_level=int(min_level))},
        }).get("hits", {}).get("hits", [])
    except Exception as e:
        return f"Помилка Wazuh Indexer: {e}"

    if not hits:
        return "Подій із таким рівнем не знайдено."

    groups = {}
    for h in hits:
        r = _parse_indexer_hit(h)
        key = (r["host"], r["src_ip"], r["user"], r["rule_id"], r["level"], r["desc"], tuple(r["mitre"]))
        ts = r["time"] or ""
        g = groups.get(key)
        if g is None:
            groups[key] = {
                "last_seen": ts,
                "host": r["host"],
                "src_ip": r["src_ip"],
                "user": r["user"],
                "rule_id": r["rule_id"],
                "level": r["level"],
                "desc": r["desc"],
                "mitre": r["mitre"],
                "cnt": 1,
            }
        else:
            g["cnt"] += 1
            if ts > g["last_seen"]:
                g["last_seen"] = ts

    if str(sort_by or "time").strip().lower() == "level":
        key_fn = lambda x: (
            x["level"],
            x["last_seen"],
            x["host"] or "",
            x["src_ip"] or "",
            x["user"] or "",
            x["rule_id"] or "",
        )
    else:
        key_fn = lambda x: (
            x["last_seen"],
            x["level"],
            x["host"] or "",
            x["src_ip"] or "",
            x["user"] or "",
            x["rule_id"] or "",
        )

    ordered = sorted(groups.values(), key=key_fn, reverse=True)[: int(limit)]
    lines = []
    for r in ordered:
        mitre_str = f" | MITRE: {','.join(r['mitre'])}" if r["mitre"] else ""
        lines.append(
            f"- {_short_ts(r['last_seen'])} | host={r['host'] or '-'} | src_ip={r['src_ip'] or '-'} | "
            f"user={r['user'] or '-'} | rule={r['rule_id']} lvl={r['level']} (x{r['cnt']}): {r['desc']}{mitre_str}"
        )
    return "\n".join(lines)


def indexer_trace_ip(ip_address: str, limit: int = DEFAULT_TRACE_LIMIT) -> str:
    ip = (ip_address or "").strip()
    extra = [{
        "bool": {
            "should": [
                {"term": {"data.srcip": ip}},
                {"term": {"data.win.eventdata.ipAddress": ip}},
                {"match_phrase": {"full_log": ip}},
            ],
            "minimum_should_match": 1,
        }
    }]
    try:
        hits = _indexer_query({
            "size": 1000,
            "sort": [{"@timestamp": {"order": "desc"}}, {"id": {"order": "desc"}}],
            "query": {"bool": _etl_bool(extra_filters=extra)},
        }).get("hits", {}).get("hits", [])
    except Exception as e:
        return f"Помилка Wazuh Indexer: {e}"

    rows = [r for h in hits if (r := _parse_indexer_hit(h))["src_ip"] == ip][: int(limit)]
    return _format_timeline(list(reversed(rows)))


def indexer_trace_user(user_name: str, limit: int = DEFAULT_TRACE_LIMIT) -> str:
    user = (user_name or "").strip()
    extra = [{
        "bool": {
            "should": [
                {"term": {"data.srcuser": user}},
                {"term": {"data.dstuser": user}},
                {"term": {"data.win.eventdata.targetUserName": user}},
                {"match_phrase": {"full_log": user}},
            ],
            "minimum_should_match": 1,
        }
    }]
    try:
        hits = _indexer_query({
            "size": 1000,
            "sort": [{"@timestamp": {"order": "desc"}}, {"id": {"order": "desc"}}],
            "query": {"bool": _etl_bool(extra_filters=extra)},
        }).get("hits", {}).get("hits", [])
    except Exception as e:
        return f"Помилка Wazuh Indexer: {e}"

    rows = [r for h in hits if (r := _parse_indexer_hit(h))["user"] == user][: int(limit)]
    return _format_timeline(list(reversed(rows)))


def indexer_get_alert_details(
    host_name: str = "",
    rule_id: str = "",
    user_name: str = "",
    ip_address: str = "",
    search_text: str = "",
    limit: int = 3,
) -> str:
    """Читає декодовані поля та full_log із Wazuh Indexer у форматі, ідентичному get_alert_details."""
    host = (host_name or "").strip()
    rid = (str(rule_id).strip() if rule_id is not None else "")
    user = (user_name or "").strip()
    ip = (ip_address or "").strip()
    search = (search_text or "").strip()
    lim = min(max(int(limit), 1), 5)

    extra = []
    if host:
        extra.append({"term": {"agent.name": host}})
    if rid:
        extra.append({"term": {"rule.id": rid}})
    if ip:
        extra.append({"bool": {"should": [
            {"term": {"data.srcip": ip}},
            {"term": {"data.win.eventdata.ipAddress": ip}},
            {"match_phrase": {"full_log": ip}},
        ], "minimum_should_match": 1}})
    if user:
        extra.append({"bool": {"should": [
            {"term": {"data.srcuser": user}},
            {"term": {"data.dstuser": user}},
            {"term": {"data.win.eventdata.targetUserName": user}},
            {"match_phrase": {"full_log": user}},
        ], "minimum_should_match": 1}})
    if search:
        extra.append({"bool": {"should": [
            {"match_phrase": {"full_log": search}},
            {"match_phrase": {"rule.description": search}},
        ], "minimum_should_match": 1}})

    try:
        hits = _indexer_query({
            "size": 500,
            "sort": [{"@timestamp": {"order": "desc"}}, {"id": {"order": "desc"}}],
            "query": {"bool": _etl_bool(extra_filters=extra)},
        }).get("hits", {}).get("hits", [])
    except Exception as e:
        return f"Помилка Wazuh Indexer: {e}"

    matched = []
    search_low = search.lower()
    for h in hits:
        p = _parse_indexer_hit(h)
        if user and p["user"] != user:
            continue
        if ip and p["src_ip"] != ip:
            continue
        if search_low:
            hay = f"{p['full_log'] or ''} {p['desc'] or ''}".lower()
            if search_low not in hay:
                continue
        matched.append({
            "time": p["time"],
            "host": p["host"],
            "src_ip": p["src_ip"],
            "user": p["user"],
            "process": p["process"],
            "props": {
                "rule_id": p["rule_id"],
                "level": p["level"],
                "description": p["desc"],
                "decoder": p["decoder"],
                "location": p["location"],
                "full_log": p["full_log"],
                **p["details"],
            },
        })
        if len(matched) >= lim:
            break

    if not matched:
        return "Детальних записів події не знайдено."

    lines = ["[Джерело: Wazuh Indexer]"]
    for r in reversed(matched):
        lines.append(_format_detail_line(r))
    return "\n".join(lines)


# =====================================================================
# 3. ACTIVE RESPONSE (GUARDRAIL IP + PROTECTED_IPS + HUMAN-IN-THE-LOOP)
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
    token = resp.text.strip()
    _WAZUH_TOKEN_CACHE["token"] = token
    _WAZUH_TOKEN_CACHE["expires_at"] = now + 600
    return token


def block_ip(host_name: str, ip_address: str) -> str:
    ip_address = (ip_address or "").strip()
    try:
        ipaddress.ip_address(ip_address)
    except ValueError:
        return (
            f"Помилка: '{ip_address}' не є коректною IP-адресою. "
            "Перевір точну IPv4-адресу із запиту або звіту та повтори виклик."
        )

    if ip_address in PROTECTED_IPS:
        return f"ВІДХИЛЕНО: IP {ip_address} у списку захищених адрес."
    if not WAZUH_API_USER or not WAZUH_API_PASS:
        return "Помилка конфігурації: у .env не задано WAZUH_API_USER або WAZUH_API_PASS."

    confirm = input(
        f"\n  [ACTIVE RESPONSE] Виконати {WAZUH_AR_COMMAND} для IP {ip_address} "
        f"на хості {host_name} через Wazuh API? [y/N]: "
    ).strip().lower()
    if confirm != "y":
        return f"Скасовано оператором: IP {ip_address} на хості {host_name} НЕ заблоковано."

    try:
        token = _get_wazuh_token()
        headers = {"Authorization": f"Bearer {token}", "Content-Type": "application/json"}
        agents_resp = http_session.get(
            f"{WAZUH_API_URL}/agents",
            params={"name": host_name, "select": "id,name,status"},
            headers=headers,
            timeout=10,
        )
        agents_resp.raise_for_status()
        items = agents_resp.json().get("data", {}).get("affected_items", [])
        if not items:
            return f"Помилка: агент '{host_name}' не знайдений у Wazuh."

        agent_id = items[0]["id"]
        if items[0].get("status") != "active":
            return f"Помилка: агент '{host_name}' (ID {agent_id}) зараз не активний."

        payload = {"command": WAZUH_AR_COMMAND, "alert": {"data": {"srcip": ip_address}}}
        ar_resp = http_session.put(
            f"{WAZUH_API_URL}/active-response",
            params={"agents_list": agent_id},
            headers=headers,
            json=payload,
            timeout=10,
        )
        if not ar_resp.ok:
            return f"Помилка Wazuh Active Response API ({ar_resp.status_code}): {ar_resp.text}"

        return (
            f"УСПІХ: Команду {WAZUH_AR_COMMAND} надіслано на {host_name} "
            f"(agent_id={agent_id}). IP {ip_address} заблоковано."
        )
    except Exception as e:
        return f"Помилка Wazuh Active Response API: {e}"


# =====================================================================
# 4. ЄДИНІ НАЗВИ ІНСТРУМЕНТІВ ТА 100% СИМЕТРИЧНІ ПРОМПТИ (GRAPH vs INDEXER)
# =====================================================================

TOOLS_IMPL_BY_BACKEND = {
    "graph": {
        "get_entities_summary": get_entities_summary,
        "get_recent_alerts": get_recent_alerts,
        "trace_ip_activity": trace_ip_activity,
        "trace_user_activity": trace_user_activity,
        "find_attack_paths": find_attack_paths,
        "get_alert_details": get_alert_details,
        "block_ip": block_ip,
    },
    "indexer": {
        "get_entities_summary": indexer_entities_summary,
        "get_recent_alerts": indexer_recent_alerts,
        "trace_ip_activity": indexer_trace_ip,
        "trace_user_activity": indexer_trace_user,
        "get_alert_details": indexer_get_alert_details,
        "block_ip": block_ip,
    },
}

FIND_ATTACK_PATHS_SCHEMA = {
    "type": "function",
    "function": {
        "name": "find_attack_paths",
        "description": (
            "Виконує структурний обхід графа Neo4j (IP -> Host -> IP -> Host) для пошуку "
            "багатохопових переходів між хостами у хронологічному порядку з перевіркою успішного входу "
            "на проміжних вузлах. Якщо ip_address не задано (порожній рядок) — повертає всі багатохопові "
            "маршрути (>=2 хопів) у графі (як із аномаліями lvl>=5, так і інформаційні bastion-переходи). "
            "Якщо ip_address вказано — повертає маршрути від цієї IP."
        ),
        "parameters": {
            "type": "object",
            "properties": {
                "ip_address": {
                    "type": "string",
                    "description": "Опціонально: початкова IP-адреса. Залиш порожнім для пошуку всіх багатохопових переходів у графі.",
                },
                "max_hops": {
                    "type": "integer",
                    "description": "Максимальна кількість переходів (1..4, за замовчуванням 3)",
                },
            },
        },
    },
}


def _make_tools_schema(source_label: str, include_paths: bool = False) -> list[dict]:
    schema = [
        {
            "type": "function",
            "function": {
                "name": "get_entities_summary",
                "description": f"Повертає перелік усіх хостів, користувачів та IP-адрес у {source_label} із кількістю подій та діапазоном рівнів критичності.",
                "parameters": {"type": "object", "properties": {}},
            },
        },
        {
            "type": "function",
            "function": {
                "name": "get_recent_alerts",
                "description": f"Повертає згруповані події безпеки з {source_label} (час, хост, IP, користувач, rule_id, рівень, опис, MITRE) із фільтром за рівнем та сортуванням за часом або критичністю.",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "min_level": {"type": "integer", "description": "Мінімальний рівень події (за замовчуванням 3)"},
                        "limit": {"type": "integer", "description": f"Кількість груп подій (за замовчуванням {DEFAULT_ALERTS_LIMIT})"},
                        "sort_by": {
                            "type": "string",
                            "enum": ["time", "level"],
                            "description": "Сортування: 'time' (найсвіжіші спочатку, за замовчуванням) або 'level' (найкритичніші спочатку)",
                        },
                    },
                },
            },
        },
        {
            "type": "function",
            "function": {
                "name": "trace_ip_activity",
                "description": "Повертає хронологію подій для конкретної IP-адреси по всіх хостах.",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "ip_address": {"type": "string", "description": "Реальна IP-адреса джерела з даних"},
                        "limit": {"type": "integer", "description": f"Максимум подій (за замовчуванням {DEFAULT_TRACE_LIMIT})"},
                    },
                    "required": ["ip_address"],
                },
            },
        },
        {
            "type": "function",
            "function": {
                "name": "trace_user_activity",
                "description": "Повертає хронологію подій для конкретного користувача по всіх хостах.",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "user_name": {"type": "string", "description": "Реальне ім'я користувача з даних"},
                        "limit": {"type": "integer", "description": f"Максимум подій (за замовчуванням {DEFAULT_TRACE_LIMIT})"},
                    },
                    "required": ["user_name"],
                },
            },
        },
    ]
    if include_paths:
        schema.append(FIND_ATTACK_PATHS_SCHEMA)
    schema.append({
        "type": "function",
        "function": {
            "name": "get_alert_details",
            "description": (
                f"Повертає розпарсені декодовані поля події (data_*, fim_*) та повний текст лога (full_log) із {source_label}. "
                "Викликай, коли потрібно перевірити конкретні деталі події: команду, аргументи, URL/payload, "
                "змінений файл, порти, PID, причину відмови чи фактичний результат дії."
            ),
            "parameters": {
                "type": "object",
                "properties": {
                    "host_name": {"type": "string", "description": "Опціонально: ім'я хоста"},
                    "rule_id": {"type": "string", "description": "Опціонально: номер правила Wazuh"},
                    "user_name": {"type": "string", "description": "Опціонально: ім'я користувача"},
                    "ip_address": {"type": "string", "description": "Опціонально: IP-адреса джерела"},
                    "search_text": {"type": "string", "description": "Опціонально: підрядок для пошуку в full_log або описі"},
                    "limit": {"type": "integer", "description": "Кількість записів (за замовчуванням 3)"},
                },
            },
        },
    })
    return schema


def _build_system_prompt(backend_desc: str) -> str:
    return f"""Ти — аналітик SOC, який розслідує інциденти кібербезпеки на основі {backend_desc}, а за явною командою оператора виконує реагування через Wazuh Active Response.

Методологія розслідування:
1. На Кроці 1 виклич одночасно get_entities_summary та get_recent_alerts для первинного огляду хостів, користувачів, IP-адрес і подій. НЕ викликай інші інструменти до отримання реальних сутностей.
2. На Кроці 2 досліди цільові (згадані у запиті) або найбільш критичні сутності (насамперед із найвищим max_lvl, починаючи з lvl>=10 та lvl>=5, уникаючи масових викликів по другорядних сканерах). Використовуй усі релевантні інструменти зі свого доступного набору відповідно до їхніх описів, щоб перевірити:
   - чи був успішний вхід після аномалій/перебору;
   - чи виникала подальша активність уже з внутрішньої IP скомпрометованого хоста на інші хости.
   Якщо одного раунду перевірок недостатньо для повної картини, виконай додаткові кроки розслідування перед формуванням звіту.
   Інструмент get_alert_details викликай ТІЛЬКИ тоді, коли запит аналітика прямо вимагає низькорівневих деталей події (конкретна команда, URL/payload, змінений шлях файлу, порт, PID, точна причина відмови чи сирий лог), і НЕ викликай його для загального огляду або серій звичайних помилок автентифікації. Отримавши відповідь get_alert_details, обов'язково процитуй у звіті конкретне значення запитаного поля та його фактичний статус виконання/відмови з full_log.
3. Класифікуй події строго за доказами, обираючи один із трьох статусів:
- штатна активність (інформаційні події рівня lvl<=3 без попередніх аномалій чи невдалих спроб, зокрема bastion-переходи адміністраторів із внутрішніх адрес на внутрішні хости — це не атака і не бічне переміщення, блокування не потрібне);
- невдала спроба атаки (лише відмови автентифікації, перебір паролів, сканування, відхилені команди БЕЗ жодного успішного входу з тієї ж IP-адреси, навіть якщо таких подій сотні або їхній рівень lvl=10). Це НЕ компрометація: у такому разі не вживай у висновку слів «компрометація» чи «підтверджений інцидент» навіть з уточненням «спроба»;
- компрометація (лише за доказом успіху: успішний вхід із тієї ж IP-адреси після серії невдалих спроб — правило 40112 «Multiple authentication failures followed by a success» або 5715 «authentication success» після серії 5760, чи заповнене поле «перший успішний вхід»; зловмисне виконання; зміна критичних файлів; підвищення привілеїв; успішний вхід із внутрішньої IP уже скомпрометованого хоста на інший хост — із зазначенням напрямку). Успішний вхід після перебору вже є компрометацією хоста входу, навіть якщо подальшої активності з нього не виявлено.
4. block_ip викликай лише за явною командою оператора. Правила рекомендацій щодо блокування:
- рекомендуй блокувати лише IP-адреси, з яких зафіксовано УСПІШНИЙ несанкціонований вхід або подальші ворожі дії (джерела компрометації);
- зовнішню IP-адресу атакувальника вказуй у парі лише з тим хостом, на який із неї був успішний вхід (точка входу); не додавай хости, на які з цієї адреси входу не було;
- для подальшого поширення вказуй пари «внутрішня IP скомпрометованого хоста + хост, на який із неї увійшли»;
- IP-адреси, з яких були лише невдалі спроби (перебір без успіху, сканування), до блокування НЕ включай;
- якщо компрометації немає — напиши «Блокування не потрібне».
5. Спирайся виключно на факти з відповідей інструментів. Не вигадуй IP, хости, команди, шляхи чи коди MITRE. Точно копіюй часові мітки (ГГ:ХХ:СС) із відповідей інструментів — не округляй і не плутай час початку серії з часом успішного входу. Для MITRE вказуй ЛИШЕ ідентифікатори з даних без пояснень у дужках.
Пиши грамотною українською мовою без русизмів. Не вставляй сирий JSON і не використовуй Markdown-таблиці. Дай стислий структурований звіт (до 20 рядків, маркованим списком):
- Хронологія ключових подій (згрупуй однотипні серії в хронологічному порядку: точний час, хост, джерело, користувач, результат)
- Висновок (почни з одного статусу дослівно: «Статус: компрометація», «Статус: невдала спроба атаки» або «Статус: штатна активність»; далі стадія події на основі доказів і напрямок поширення, якщо зачеплено кілька хостів)
- Ідентифікатори MITRE ATT&CK (тільки коди з даних; якщо інциденту немає — «Не застосовується»)
- Рекомендації щодо реагування (пари «Блокувати IP <IP> на хості <хост>» лише для джерел компрометації або «Блокування не потрібне»)."""


BACKENDS = {
    "graph": {
        "tools": _make_tools_schema("графовій БД Neo4j", include_paths=True),
        "system_prompt": _build_system_prompt("графової БД Neo4j"),
    },
    "indexer": {
        "tools": _make_tools_schema("Wazuh Indexer", include_paths=False),
        "system_prompt": _build_system_prompt("Wazuh Indexer"),
    },
}

BLOCK_IP_SCHEMA = {
    "type": "function",
    "function": {
        "name": "block_ip",
        "description": "Виконує Active Response через Wazuh API (firewall-drop): блокує вказану IP-адресу на заданому хості після підтвердження оператора.",
        "parameters": {
            "type": "object",
            "properties": {
                "host_name": {"type": "string", "description": "Ім'я цільового хоста"},
                "ip_address": {"type": "string", "description": "Реальна IPv4-адреса для блокування"},
            },
            "required": ["host_name", "ip_address"],
        },
    },
}

AR_SYSTEM_PROMPT = (
    "Ти — модуль реагування SOC (Wazuh Active Response). "
    "Виклич інструмент block_ip для кожної цілі із запиту оператора або рекомендацій попереднього звіту. "
    "Копіюй IPv4-адресу посимвольно без змін. "
    "Якщо block_ip повернув помилку формату IP — виправ адресу і виклич block_ip повторно. "
    "Після завершення коротко відзвітуй українською мовою."
)


def _extract_field(obj, key, default=0):
    if isinstance(obj, dict):
        return obj.get(key, default)
    val = getattr(obj, key, default)
    return default if val is None else val


def _save_metrics(record: dict, path: str):
    with open(path, "a", encoding="utf-8") as f:
        f.write(json.dumps(record, ensure_ascii=False) + "\n")


# =====================================================================
# 5. ОСНОВНИЙ ЦИКЛ РОЗСЛІДУВАННЯ (A/B: GRAPH vs INDEXER)
# =====================================================================

def investigate(
    user_query: str,
    backend: str = "graph",
    max_steps: int = DEFAULT_MAX_STEPS,
    allow_ar: bool = False,
    prior_report: str | None = None,
    scenario: str = "BENCH",
    metrics_path: str = METRICS_FILE,
    quiet: bool = False,
) -> dict:
    if backend not in BACKENDS:
        raise ValueError(f"Невідомий бекенд '{backend}'. Доступні: {list(BACKENDS.keys())}")

    t_start = time.perf_counter()
    cfg = BACKENDS[backend]
    sys_prompt = AR_SYSTEM_PROMPT if allow_ar else cfg["system_prompt"]

    messages = [{"role": "system", "content": sys_prompt}]
    if prior_report:
        if allow_ar:
            messages.append({"role": "assistant", "content": prior_report})
        else:
            messages.append({"role": "user", "content": "Проведи первинне розслідування інциденту."})
            messages.append({"role": "assistant", "content": prior_report[-3500:]})
    messages.append({"role": "user", "content": user_query})

    tools = [BLOCK_IP_SCHEMA] if allow_ar else cfg["tools"]
    mode = "active_response" if allow_ar else "investigation"
    tools_impl = TOOLS_IMPL_BY_BACKEND[backend]

    seen_calls = set()
    tool_trace = []
    total_prompt_tokens = 0
    total_eval_tokens = 0
    peak_prompt_tokens = 0
    llm_time_sec = 0.0
    tool_time_sec = 0.0
    llm_load_sec = 0.0
    duplicate_calls = 0
    tool_errors = 0
    done_reasons = []
    steps_taken = 0
    forced_final_step = False
    final_answer = None

    for step in range(1, max_steps + 1):
        steps_taken = step
        step_t0 = time.perf_counter()
        if not quiet:
            print(f"  [Крок {step}] Запит до {OLLAMA_MODEL} ({backend})...", flush=True)
        try:
            response = ollama_client.chat(
                model=OLLAMA_MODEL,
                messages=messages,
                tools=tools,
                options=GENERATION_OPTIONS,
                **_CHAT_EXTRA_KWARGS,
            )
        except Exception as e:
            final_answer = f"Помилка зв'язку з Ollama: {e}"
            break

        step_sec = round(time.perf_counter() - step_t0, 2)
        llm_time_sec += step_sec
        llm_load_sec += float(_extract_field(response, "load_duration", 0)) / 1e9
        p_tok = int(_extract_field(response, "prompt_eval_count", 0))
        e_tok = int(_extract_field(response, "eval_count", 0))
        peak_prompt_tokens = max(peak_prompt_tokens, p_tok)
        total_prompt_tokens += p_tok
        total_eval_tokens += e_tok
        done_reasons.append(str(_extract_field(response, "done_reason", "")))

        msg = response["message"]
        messages.append(msg)

        tool_calls = getattr(msg, "tool_calls", None)
        if not tool_calls:
            content = getattr(msg, "content", None)
            final_answer = content if content else "Агент не дав текстової відповіді."
            break

        for call in tool_calls:
            fn_name = call.function.name
            fn_args = call.function.arguments or {}
            if isinstance(fn_args, str):
                try:
                    fn_args = json.loads(fn_args)
                except json.JSONDecodeError:
                    fn_args = {}
            if not isinstance(fn_args, dict):
                fn_args = {}

            call_key = (fn_name, json.dumps(fn_args, sort_keys=True))
            if call_key in seen_calls:
                duplicate_calls += 1
                messages.append({
                    "role": "tool",
                    "tool_name": fn_name,
                    "content": "Цей інструмент із такими самими аргументами вже викликався. Використай отримані дані для відповіді.",
                })
                continue
            seen_calls.add(call_key)

            if not quiet:
                print(f"  [Крок {step}] Інструмент: {fn_name}({fn_args})", flush=True)
            fn = tools_impl.get(fn_name)
            t_tool0 = time.perf_counter()
            try:
                result = fn(**fn_args) if fn else f"Невідомий інструмент: {fn_name}"
            except Exception as e:
                result = f"Помилка: {e}"
            tool_ms = round((time.perf_counter() - t_tool0) * 1000, 2)
            tool_time_sec += tool_ms / 1000.0

            if fn_name == "block_ip" and isinstance(result, str) and "не є коректною IP-адресою" in result:
                ctx_ips = sorted(set(RE_HAS_IP.findall(f"{prior_report or ''} {user_query}")))
                if ctx_ips:
                    result += f" Коректні IP: {', '.join(ctx_ips)}. Виклич block_ip ще раз із точною адресою."

            text_result = result if isinstance(result, str) else json.dumps(result, ensure_ascii=False, default=str)
            if not fn or text_result.startswith(("Помилка", "Невідомий інструмент")):
                tool_errors += 1
            lines_count = len(text_result.splitlines())
            if not quiet:
                print(f"    -> рядків: {lines_count} | БД: {tool_ms}мс (LLM: {step_sec}с)", flush=True)

            tool_trace.append({
                "step": step,
                "tool": fn_name,
                "args": fn_args,
                "time_ms": tool_ms,
                "result_lines": lines_count,
                "result": text_result,
            })
            messages.append({"role": "tool", "tool_name": fn_name, "content": text_result})

    if final_answer is None:
        forced_final_step = True
        steps_taken += 1
        messages.append({
            "role": "user",
            "content": "Ліміт викликів інструментів вичерпано. Сформуй фінальну відповідь на основі зібраних даних.",
        })
        try:
            fin_t0 = time.perf_counter()
            response = ollama_client.chat(
                model=OLLAMA_MODEL,
                messages=messages,
                options=GENERATION_OPTIONS,
                **_CHAT_EXTRA_KWARGS,
            )
            llm_time_sec += round(time.perf_counter() - fin_t0, 2)
            llm_load_sec += float(_extract_field(response, "load_duration", 0)) / 1e9
            p_tok = int(_extract_field(response, "prompt_eval_count", 0))
            peak_prompt_tokens = max(peak_prompt_tokens, p_tok)
            total_prompt_tokens += p_tok
            total_eval_tokens += int(_extract_field(response, "eval_count", 0))
            done_reasons.append(str(_extract_field(response, "done_reason", "")))
            content = getattr(response["message"], "content", None)
            final_answer = content if content else "Агент не дав текстової відповіді."
        except Exception as e:
            final_answer = f"Помилка фіналізації в Ollama: {e}"

    total_sec = round(time.perf_counter() - t_start, 2)
    final_done_reason = done_reasons[-1] if done_reasons else ""
    ctx_near_limit = peak_prompt_tokens >= int(0.9 * OLLAMA_NUM_CTX)

    metrics = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "scenario": scenario,
        "backend": backend,
        "prompt_version": PROMPT_VERSION,
        "mode": mode,
        "index": INDEXER_INDEX,
        "from_ts": INDEXER_FROM_TS,
        "to_ts": INDEXER_TO_TS,
        "max_steps": max_steps,
        "model": OLLAMA_MODEL,
        "think": OLLAMA_THINK,
        "options": GENERATION_OPTIONS,
        "query": user_query,
        "steps": steps_taken,
        "forced_final_step": forced_final_step,
        "done_reason": final_done_reason,
        "done_reasons": done_reasons,
        "ctx_near_limit": ctx_near_limit,
        "total_time_sec": total_sec,
        "llm_time_sec": round(llm_time_sec, 2),
        "tool_time_sec": round(tool_time_sec, 4),
        "llm_load_sec": round(llm_load_sec, 2),
        "peak_prompt_tokens": peak_prompt_tokens,
        "duplicate_calls": duplicate_calls,
        "tool_errors": tool_errors,
        "prompt_tokens": total_prompt_tokens,
        "completion_tokens": total_eval_tokens,
        "total_tokens": total_prompt_tokens + total_eval_tokens,
        "tool_calls": tool_trace,
        "answer": final_answer,
    }
    _save_metrics(metrics, metrics_path)

    if not quiet:
        print(
            f"\n  [Метрики] {backend} | {scenario} | {total_sec}с (БД: {tool_time_sec * 1000:.1f}мс) | "
            f"кроки={steps_taken} | tok={total_prompt_tokens}/{total_eval_tokens} | peak={peak_prompt_tokens} | "
            f"done={final_done_reason or '-'} -> {metrics_path}"
        )
    return metrics


# =====================================================================
# 6. CLI ТОЧКА ВХОДУ
# =====================================================================

def main():
    parser = argparse.ArgumentParser(description="A/B бенчмарк SOC AI-Agent (Neo4j graph vs Wazuh Indexer)")
    parser.add_argument("--backend", default="graph", choices=["graph", "indexer"], help="Бекенд даних")
    parser.add_argument("--query", help="Одноразовий або пакетний запит без інтерактивного чату")
    parser.add_argument("--runs", type=int, default=1, help="Кількість прогонів для --query")
    parser.add_argument("--max-steps", type=int, default=DEFAULT_MAX_STEPS, help="Максимум кроків розслідування (за замовчуванням 8)")
    parser.add_argument("--scenario", default="BENCH", help="Мітка сценарію (s1_dwell, s2_fresh, s3_bastion, s4_stolen_keys, s5_mixed_bastion)")
    parser.add_argument("--metrics", default=METRICS_FILE, help="Файл метрик JSONL")
    parser.add_argument("--quiet", action="store_true", help="Приховати покроковий вивід")
    args = parser.parse_args()

    try:
        if args.query:
            for i in range(1, args.runs + 1):
                print(f"\n=== Прогін {i}/{args.runs} ({args.backend} | {args.scenario}) ===", flush=True)
                rec = investigate(
                    args.query,
                    backend=args.backend,
                    max_steps=args.max_steps,
                    scenario=args.scenario,
                    metrics_path=args.metrics,
                    quiet=args.quiet,
                )
                print("\n" + rec["answer"] + "\n")
            return

        print(
            f"SOC Bench Agent запущено (бекенд: {args.backend} | модель: {OLLAMA_MODEL} | лог: {args.metrics}).\n"
            "Команди: запит аналітика | 'new' (новий контекст) | 'блокуй ...' (AR) | 'exit'\n"
        )
        ar_recommendations = []
        last_report = None
        while True:
            q = input(f"SOC[{args.backend}]> ").strip()
            if not q or q.lower() in ("exit", "quit"):
                break
            if q.lower() in ("new", "reset"):
                last_report = None
                ar_recommendations.clear()
                print("\nКонтекст сесії очищено.\n")
                continue

            if AR_COMMAND.match(q):
                explicit_ip = bool(RE_HAS_IP.search(q))
                if not ar_recommendations and not last_report and not explicit_ip:
                    print("\nСпочатку проведіть розслідування: немає звіту з рекомендаціями.\n")
                    continue
                prior_ctx = (
                    "Рекомендації щодо реагування з попередніх розслідувань:\n" + "\n".join(ar_recommendations)
                    if ar_recommendations
                    else last_report
                )
                rec = investigate(
                    q, backend=args.backend, max_steps=args.max_steps, allow_ar=True, prior_report=prior_ctx,
                    scenario=args.scenario, metrics_path=args.metrics, quiet=args.quiet,
                )
            else:
                rec = investigate(
                    q, backend=args.backend, max_steps=args.max_steps, prior_report=last_report,
                    scenario=args.scenario, metrics_path=args.metrics, quiet=args.quiet,
                )
                ans = rec["answer"]
                if not ans.startswith("Помилка"):
                    parts = RE_REC_SPLIT.split(ans)
                    rec_text = parts[-1].strip() if len(parts) > 1 else ""
                    if RE_HAS_IP.search(rec_text) and rec_text not in ar_recommendations:
                        ar_recommendations.append(rec_text)
                    last_report = ans[-3500:]
            print("\n" + rec["answer"] + "\n")
    finally:
        close_clients()


if __name__ == "__main__":
    main()