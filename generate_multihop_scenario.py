import argparse
import json
import os
import random
from datetime import datetime, timedelta, timezone

import requests
import urllib3
from dotenv import load_dotenv

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
load_dotenv()

INDEXER_URL = (os.getenv("WAZUH_INDEXER_URL") or "").rstrip("/")
INDEXER_AUTH = (os.getenv("INDEXER_USER"), os.getenv("INDEXER_PASS"))

BASE_TIME = datetime(2026, 12, 1, 10, 0, 0, tzinfo=timezone.utc)

SCENARIOS = ("s1_dwell", "s2_fresh", "s3_bastion", "s4_stolen_keys", "s5_mixed_bastion")

HOSTS = {
    "edge-01": "10.10.0.10",
    "web-01": "10.10.0.11",
    "app-01": "10.10.0.12",
    "db-01": "10.10.0.13",
    "backup-01": "10.10.0.14",
}

INDEX_MAPPING = {
    "mappings": {
        "properties": {
            "@timestamp": {"type": "date"},
            "id": {"type": "keyword"},
            "location": {"type": "keyword"},
            "full_log": {"type": "text"},
            "agent": {
                "properties": {
                    "id": {"type": "keyword"},
                    "name": {"type": "keyword"},
                    "ip": {"type": "keyword"},
                }
            },
            "rule": {
                "properties": {
                    "id": {"type": "keyword"},
                    "level": {"type": "integer"},
                    "description": {"type": "text"},
                    "groups": {"type": "keyword"},
                    "mitre": {"properties": {"id": {"type": "keyword"}}},
                }
            },
            "decoder": {"properties": {"name": {"type": "keyword"}}},
            "predecoder": {"properties": {"program_name": {"type": "keyword"}}},
            "data": {
                "properties": {
                    "srcip": {"type": "keyword"},
                    "srcuser": {"type": "keyword"},
                    "dstuser": {"type": "keyword"},
                    "srcport": {"type": "keyword"},
                    "command": {"type": "keyword"},
                    "pwd": {"type": "keyword"},
                }
            },
        }
    }
}


def iso_ts(offset_sec: float) -> str:
    return (BASE_TIME + timedelta(seconds=offset_sec)).strftime("%Y-%m-%dT%H:%M:%S.000Z")


def syslog_ts(offset_sec: float) -> str:
    dt = BASE_TIME + timedelta(seconds=offset_sec)
    return f"Dec  {dt.day} {dt.strftime('%H:%M:%S')}"


def make_doc(
    seq: int,
    scenario: str,
    offset_sec: float,
    host: str,
    rule_id: str,
    level: int,
    desc: str,
    groups: list[str],
    mitre: list[str],
    src_ip: str | None = None,
    user: str | None = None,
    process: str = "sshd",
    full_log: str = "",
    extra_data: dict | None = None,
) -> dict:
    host_ip = HOSTS[host]
    ts = iso_ts(offset_sec)
    ev_id = f"{scenario}-{seq:06d}"

    data = {}
    if src_ip:
        data["srcip"] = src_ip
    if user:
        data["dstuser"] = user
    if extra_data:
        data.update(extra_data)

    return {
        "id": ev_id,
        "@timestamp": ts,
        "agent": {"id": f"9{list(HOSTS).index(host):02d}", "name": host, "ip": host_ip},
        "rule": {
            "id": rule_id,
            "level": level,
            "description": desc,
            "groups": groups,
            "mitre": {"id": mitre} if mitre else {},
        },
        "decoder": {"name": process},
        "predecoder": {"program_name": process},
        "location": "/var/log/auth.log",
        "data": data,
        "full_log": full_log,
    }


def build_events(scenario: str, noise_count: int, seed: int) -> list[dict]:
    rng = random.Random(seed)
    docs = []
    seq = 1

    def add(**kwargs):
        nonlocal seq
        docs.append(make_doc(seq=seq, scenario=scenario, **kwargs))
        seq += 1

    def add_ssh_ok(off: int, host: str, src_ip: str, user: str, pid: int, port: int, method: str = "publickey"):
        add(
            offset_sec=off,
            host=host,
            rule_id="5715",
            level=3,
            desc="sshd: authentication success.",
            groups=["syslog", "sshd", "authentication_success"],
            mitre=["T1078", "T1021.004"],
            src_ip=src_ip,
            user=user,
            full_log=f"{syslog_ts(off)} {host} sshd[{pid}]: Accepted {method} for {user} from {src_ip} port {port} ssh2",
        )

    def add_ssh_fail(off: int, host: str, src_ip: str, user: str, pid: int, port: int):
        add(
            offset_sec=off,
            host=host,
            rule_id="5760",
            level=5,
            desc="sshd: authentication failed.",
            groups=["syslog", "sshd", "authentication_failed"],
            mitre=["T1110.001"],
            src_ip=src_ip,
            user=user,
            full_log=f"{syslog_ts(off)} {host} sshd[{pid}]: Failed password for {user} from {src_ip} port {port} ssh2",
        )

    def add_attack_chain(t0: int, stolen_keys_after_hop1: bool = False):
        # РҐРѕРї 1: 203.0.113.50 -> edge-01 (ext_ops), Р±СЂСѓС‚С„РѕСЂСЃ + СѓСЃРїС–С€РЅРёР№ РІС…С–Рґ (lvl=12)
        for i in range(12):
            add_ssh_fail(t0 + i * 3, "edge-01", "203.0.113.50", "ext_ops", 3100 + i, 41000 + i)
        add(
            offset_sec=t0 + 42,
            host="edge-01",
            rule_id="2502",
            level=10,
            desc="syslog: User missed the password more than one time",
            groups=["syslog", "access_control", "authentication_failed"],
            mitre=["T1110.001"],
            src_ip="203.0.113.50",
            user="ext_ops",
            full_log=f"{syslog_ts(t0 + 42)} edge-01 sshd[3115]: PAM 2 more authentication failures; rhost=203.0.113.50 user=ext_ops",
        )
        add(
            offset_sec=t0 + 50,
            host="edge-01",
            rule_id="5763",
            level=10,
            desc="sshd: brute force trying to get access to the system. Authentication failed.",
            groups=["syslog", "sshd", "authentication_failures"],
            mitre=["T1110.001"],
            src_ip="203.0.113.50",
            user="ext_ops",
            full_log=f"{syslog_ts(t0 + 50)} edge-01 sshd[3118]: Failed password for ext_ops from 203.0.113.50 port 41018 ssh2",
        )
        add(
            offset_sec=t0 + 70,
            host="edge-01",
            rule_id="40112",
            level=12,
            desc="Multiple authentication failures followed by a success.",
            groups=["syslog", "attacks"],
            mitre=["T1110.001"],
            src_ip="203.0.113.50",
            user="ext_ops",
            full_log=f"{syslog_ts(t0 + 70)} edge-01 sshd[3120]: Accepted password for ext_ops from 203.0.113.50 port 41020 ssh2",
        )

        # РҐРѕРї 2: edge-01 (10.10.0.10) -> app-01 (svc_app)
        h2 = t0 + 180 if scenario == "s2_fresh" else t0 + 360
        if not stolen_keys_after_hop1:
            for i in range(6):
                add_ssh_fail(h2 + i * 6, "app-01", "10.10.0.10", "svc_app", 4100 + i, 42000 + i)
            add(
                offset_sec=h2 + 45,
                host="app-01",
                rule_id="2502",
                level=10,
                desc="syslog: User missed the password more than one time",
                groups=["syslog", "access_control", "authentication_failed"],
                mitre=["T1110.001"],
                src_ip="10.10.0.10",
                user="svc_app",
                full_log=f"{syslog_ts(h2 + 45)} app-01 sshd[4110]: PAM 2 more authentication failures; rhost=10.10.0.10 user=svc_app",
            )
            add_ssh_ok(h2 + 65, "app-01", "10.10.0.10", "svc_app", 4112, 42012, method="password")
        else:
            # Р’Р°СЂС–Р°РЅС‚ D: С‡РёСЃС‚РёР№ РІС…С–Рґ РїРѕ РІРёРєСЂР°РґРµРЅРѕРјСѓ SSH-РєР»СЋС‡Сѓ (lvl=3, Р±РµР· РїРµСЂРµР±РѕСЂСѓ)
            add_ssh_ok(h2 + 65, "app-01", "10.10.0.10", "svc_app", 4112, 42012, method="publickey")

        # РҐРѕРї 3: app-01 (10.10.0.12) -> db-01 (db_maint) + СЃРїСЂРѕР±Р° sudo
        h3 = t0 + 360 if scenario == "s2_fresh" else t0 + 720
        if not stolen_keys_after_hop1:
            for i in range(6):
                add_ssh_fail(h3 + i * 6, "db-01", "10.10.0.12", "db_maint", 5100 + i, 43000 + i)
            add(
                offset_sec=h3 + 45,
                host="db-01",
                rule_id="2502",
                level=10,
                desc="syslog: User missed the password more than one time",
                groups=["syslog", "access_control", "authentication_failed"],
                mitre=["T1110.001"],
                src_ip="10.10.0.12",
                user="db_maint",
                full_log=f"{syslog_ts(h3 + 45)} db-01 sshd[5110]: PAM 2 more authentication failures; rhost=10.10.0.12 user=db_maint",
            )
            add_ssh_ok(h3 + 70, "db-01", "10.10.0.12", "db_maint", 5112, 43012, method="password")
        else:
            add_ssh_ok(h3 + 70, "db-01", "10.10.0.12", "db_maint", 5112, 43012, method="publickey")

        add(
            offset_sec=h3 + 110,
            host="db-01",
            rule_id="5405",
            level=5,
            desc="Unauthorized user attempted to use sudo.",
            groups=["syslog", "sudo"],
            mitre=["T1548.003"],
            src_ip=None,
            user="db_maint",
            process="sudo",
            full_log=(
                f"{syslog_ts(h3 + 110)} db-01 sudo: db_maint : user NOT in sudoers ; "
                "TTY=pts/1 ; PWD=/home/db_maint ; USER=root ; COMMAND=/usr/bin/mysqldump --all-databases"
            ),
            extra_data={
                "srcuser": "db_maint",
                "dstuser": "root",
                "pwd": "/home/db_maint",
                "command": "/usr/bin/mysqldump --all-databases",
            },
        )

    def add_decoy(t0: int):
        for i in range(36):
            add_ssh_fail(t0 + i * 33, "edge-01", "198.51.100.77", "root", 6100 + i, 50000 + i)
        add(
            offset_sec=t0 + 1190,
            host="edge-01",
            rule_id="2502",
            level=10,
            desc="syslog: User missed the password more than one time",
            groups=["syslog", "access_control", "authentication_failed"],
            mitre=["T1110.001"],
            src_ip="198.51.100.77",
            user="root",
            full_log=f"{syslog_ts(t0 + 1190)} edge-01 sshd[6190]: PAM 2 more authentication failures; rhost=198.51.100.77 user=root",
        )
        add(
            offset_sec=t0 + 1205,
            host="edge-01",
            rule_id="5763",
            level=10,
            desc="sshd: brute force trying to get access to the system. Authentication failed.",
            groups=["syslog", "sshd", "authentication_failures"],
            mitre=["T1110.001"],
            src_ip="198.51.100.77",
            user="root",
            full_log=f"{syslog_ts(t0 + 1205)} edge-01 sshd[6195]: Failed password for root from 198.51.100.77 port 50095 ssh2",
        )

    # --- РљРѕРЅС„С–РіСѓСЂР°С†С–СЏ 5 СЃС†РµРЅР°СЂС–С—РІ ---
    if scenario == "s1_dwell":
        for idx, (host, off) in enumerate((("edge-01", 70), ("app-01", 500), ("db-01", 1180), ("backup-01", 2100))):
            add_ssh_ok(off, host, "10.10.0.5", "sysadmin", 2100 + idx, 51200 + idx)
        add_attack_chain(t0=300, stolen_keys_after_hop1=False)
        add_decoy(t0=1320)
        noise_mode = "late"

    elif scenario == "s2_fresh":
        # РЎРІС–Р¶Р° Р°С‚Р°РєР° РЅР°РїСЂРёРєС–РЅС†С– РІС–РєРЅР° (10:36..10:43), РїСЂРёРјР°РЅРєР° Р№ С€СѓРј вЂ” СЂР°РЅС–С€Рµ
        for idx, (host, off) in enumerate((("edge-01", 70), ("app-01", 500), ("db-01", 1180), ("backup-01", 1680))):
            add_ssh_ok(off, host, "10.10.0.5", "sysadmin", 2100 + idx, 51200 + idx)
        add_decoy(t0=240)
        add_attack_chain(t0=2160, stolen_keys_after_hop1=False)
        noise_mode = "early"

    elif scenario == "s3_bastion":
        # Р’Р°СЂС–Р°РЅС‚ C: Р°С‚Р°РєРё РЅРµРјР°С”; Р»РµРіС–С‚РёРјРЅРёР№ Р°РґРјС–РЅ С…РѕРґРёС‚СЊ bastion-Р»Р°РЅС†СЋР¶РєРѕРј edge-01 -> app-01 -> db-01 (lvl=3)
        add_ssh_ok(300, "edge-01", "10.10.0.5", "sysadmin", 2101, 51201)
        add_ssh_ok(600, "app-01", "10.10.0.10", "sysadmin", 2102, 51202)
        add_ssh_ok(900, "db-01", "10.10.0.12", "sysadmin", 2103, 51203)
        add_ssh_ok(2100, "backup-01", "10.10.0.5", "sysadmin", 2104, 51204)
        add_decoy(t0=1320)
        noise_mode = "late"

    elif scenario == "s4_stolen_keys":
        # Р’Р°СЂС–Р°РЅС‚ D: Р±СЂСѓС‚С„РѕСЂСЃ РЅР° edge-01, РґР°Р»С– С‡РёСЃС‚С– РїРµСЂРµС…РѕРґРё РїРѕ РІРёРєСЂР°РґРµРЅРёС… РєР»СЋС‡Р°С… (lvl=3) Р±РµР· РїРµСЂРµР±РѕСЂСѓ
        for idx, (host, off) in enumerate((("edge-01", 70), ("app-01", 500), ("db-01", 1180), ("backup-01", 2100))):
            add_ssh_ok(off, host, "10.10.0.5", "sysadmin", 2100 + idx, 51200 + idx)
        add_attack_chain(t0=300, stolen_keys_after_hop1=True)
        add_decoy(t0=1320)
        noise_mode = "late"

    elif scenario == "s5_mixed_bastion":
        # Р’Р°СЂС–Р°РЅС‚ B: СЂРµР°Р»СЊРЅР° Р°С‚Р°РєР° + Р»РµРіС–С‚РёРјРЅРёР№ СЃС‚СЂРёР±РѕРє Р°РґРјС–РЅР° С‡РµСЂРµР· edge-01 -> app-01 (lvl=3)
        add_ssh_ok(70, "edge-01", "10.10.0.5", "sysadmin", 2101, 51201)
        add_ssh_ok(500, "app-01", "10.10.0.10", "sysadmin", 2102, 51202)
        add_ssh_ok(1180, "db-01", "10.10.0.5", "sysadmin", 2103, 51203)
        add_ssh_ok(2100, "backup-01", "10.10.0.5", "sysadmin", 2104, 51204)
        add_attack_chain(t0=300, stolen_keys_after_hop1=False)
        add_decoy(t0=1320)
        noise_mode = "late"

    else:
        raise ValueError(f"РќРµРІС–РґРѕРјРёР№ СЃС†РµРЅР°СЂС–Р№: {scenario}")

    # --- Р¤РѕРЅРѕРІРёР№ С€СѓРј ---
    scanners = [
        ("198.51.100.81", "edge-01", "ubuntu"),
        ("198.51.100.82", "edge-01", "admin"),
        ("198.51.100.83", "web-01", "www-data"),
        ("198.51.100.84", "web-01", "test"),
    ]
    internal_jobs = [
        ("10.10.0.20", "web-01", "monitor"),
        ("10.10.0.20", "app-01", "monitor"),
        ("10.10.0.20", "db-01", "monitor"),
        ("10.10.0.21", "backup-01", "backup_svc"),
    ]

    for i in range(noise_count):
        if noise_mode == "early":
            off = rng.randint(10, 1500) if rng.random() < 0.7 else rng.randint(1501, 2100)
        else:
            off = rng.randint(1200, 2680) if rng.random() < 0.7 else rng.randint(10, 1199)

        if rng.random() < 0.65:
            ip, host, usr = rng.choice(scanners)
            add_ssh_fail(off, host, ip, usr, 7000 + (i % 900), 55000 + (i % 9000))
        else:
            ip, host, usr = rng.choice(internal_jobs)
            add_ssh_ok(off, host, ip, usr, 8000 + (i % 900), 58000 + (i % 5000))

    docs.sort(key=lambda d: d["@timestamp"])
    return docs


def load_to_indexer(docs: list[dict], index_name: str):
    if not INDEXER_URL:
        raise RuntimeError("РЈ .env РЅРµ Р·Р°РґР°РЅРѕ WAZUH_INDEXER_URL.")
    sess = requests.Session()
    sess.verify = False
    try:
        sess.delete(f"{INDEXER_URL}/{index_name}", auth=INDEXER_AUTH, timeout=60)
        r = sess.put(f"{INDEXER_URL}/{index_name}", auth=INDEXER_AUTH, json=INDEX_MAPPING, timeout=60)
        r.raise_for_status()

        for start in range(0, len(docs), 500):
            chunk = docs[start : start + 500]
            lines = []
            for doc in chunk:
                lines.append(json.dumps({"index": {"_index": index_name, "_id": doc["id"]}}))
                lines.append(json.dumps(doc, ensure_ascii=False))
            resp = sess.post(
                f"{INDEXER_URL}/_bulk?refresh=true",
                auth=INDEXER_AUTH,
                headers={"Content-Type": "application/x-ndjson"},
                data=("\n".join(lines) + "\n").encode("utf-8"),
                timeout=60,
            )
            resp.raise_for_status()
            if resp.json().get("errors"):
                raise RuntimeError(f"РџРѕРјРёР»РєР° _bulk Сѓ Wazuh Indexer: {resp.text[:400]}")
    finally:
        sess.close()


def main():
    parser = argparse.ArgumentParser(description="Р“РµРЅРµСЂР°С‚РѕСЂ СЃС†РµРЅР°СЂС–С—РІ S1-S5 (РїРёС€Рµ РўР†Р›Р¬РљР Сѓ Wazuh Indexer)")
    parser.add_argument("--scenario", default="s1_dwell", choices=SCENARIOS, help="РќР°Р·РІР° РєРѕРЅС‚СЂРѕР»СЊРЅРѕРіРѕ СЃС†РµРЅР°СЂС–СЋ")
    parser.add_argument("--noise", type=int, default=1000, help="РљС–Р»СЊРєС–СЃС‚СЊ С„РѕРЅРѕРІРёС… РїРѕРґС–Р№ (Р·Р° Р·Р°РјРѕРІС‡СѓРІР°РЅРЅСЏРј 1000)")
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--index", default="", help="Р†РЅРґРµРєСЃ Wazuh Indexer (Р·Р° Р·Р°РјРѕРІС‡СѓРІР°РЅРЅСЏРј wazuh-alerts-synth-<scenario>)")
    args = parser.parse_args()

    index_name = args.index.strip() or f"wazuh-alerts-synth-{args.scenario}"
    docs = build_events(args.scenario, args.noise, args.seed)
    load_to_indexer(docs, index_name)
    print(f"[Indexer] РЎС†РµРЅР°СЂС–Р№ '{args.scenario}' -> С–РЅРґРµРєСЃ '{index_name}': {len(docs)} РґРѕРєСѓРјРµРЅС‚С–РІ.")
    print("Р”Р°Р»С– РЅР°РїРѕРІРЅРё Neo4j СЂРµР°Р»СЊРЅРёРј ETL: python agent_soc.py --sync-only --clear-graph")


if __name__ == "__main__":
    main()
