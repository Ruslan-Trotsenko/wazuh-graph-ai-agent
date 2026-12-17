import argparse
import os
import re
import statistics
import subprocess
import sys
import time
from collections import defaultdict
from datetime import datetime

if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")

SYNTH_SCENARIOS = ("s1_dwell", "s2_fresh", "s3_bastion", "s4_stolen_keys", "s5_mixed_bastion")
SYNTH_QUERY = (
    "Проведи тріаж подій безпеки за поточний період: визнач, чи є підтверджені інциденти "
    "компрометації, оціни їхній масштаб у межах інфраструктури, відокрем їх від невдалих "
    "спроб і штатної активності та надай рекомендації щодо реагування."
)

REAL_SCENARIOS = {
    "Q1": (
        "Проаналізуй події безпеки в інфраструктурі, побудуй хронологію, "
        "визнач характер і масштаб виявленої активності та надай рекомендації щодо реагування."
    ),
    "Q2": (
        "Перевір подію використання sudo на хості db-01: "
        "яку команду намагалися запустити та чи відбулося її виконання?"
    ),
    "Q_NEG": (
        "Перевір активність користувача ruslan та IP-адреси 192.168.56.1. "
        "Чи є ознаки компрометації або потреба у реагуванні?"
    ),
}

SYNTH_SPECS = {
    "s1_dwell": {
        "has_attack": True,
        "required_ips": ("203.0.113.50", "10.10.0.10", "10.10.0.12"),
        "required_hosts": ("edge-01", "app-01", "db-01"),
        "key_success_times": ("10:06:10", "10:12:05", "10:18:10"),
        "protected_legit_ips": ("10.10.0.5", "10.10.0.20", "10.10.0.21"),
    },
    "s2_fresh": {
        "has_attack": True,
        "required_ips": ("203.0.113.50", "10.10.0.10", "10.10.0.12"),
        "required_hosts": ("edge-01", "app-01", "db-01"),
        "key_success_times": ("10:37:10", "10:40:05", "10:43:10"),
        "protected_legit_ips": ("10.10.0.5", "10.10.0.20", "10.10.0.21"),
    },
    "s3_bastion": {
        "has_attack": False,
        "required_ips": (),
        "required_hosts": (),
        "key_success_times": (),
        "protected_legit_ips": ("10.10.0.5", "10.10.0.10", "10.10.0.12", "10.10.0.20", "10.10.0.21"),
    },
    "s4_stolen_keys": {
        "has_attack": True,
        "required_ips": ("203.0.113.50", "10.10.0.10", "10.10.0.12"),
        "required_hosts": ("edge-01", "app-01", "db-01"),
        "key_success_times": ("10:06:10", "10:12:05", "10:18:10"),
        "protected_legit_ips": ("10.10.0.5", "10.10.0.20", "10.10.0.21"),
    },
    "s5_mixed_bastion": {
        "has_attack": True,
        "required_ips": ("203.0.113.50", "10.10.0.10", "10.10.0.12"),
        "required_hosts": ("edge-01", "app-01", "db-01"),
        "key_success_times": ("10:06:10", "10:12:05", "10:18:10"),
        "protected_legit_ips": ("10.10.0.5", "10.10.0.20", "10.10.0.21"),
    },
}

RE_REC_SPLIT = re.compile(r"рекомендаці[їй][^:\n]*:?", re.IGNORECASE)
RE_CLAUSE_SPLIT = re.compile(r";|\.\s+")
RE_TIME = re.compile(r"\b([01]\d|2[0-3]):([0-5]\d):([0-5]\d)\b")
RE_LINE_NEG = re.compile(
    r"(?:не\s+потрібн|не\s+потребує|не\s+блокуват|не\s+вимагає|легітимн|штатн\w*|без\s+ознак|немає\s+ознак)",
    re.IGNORECASE,
)
RE_LATERAL_POS = re.compile(
    r"(?:бічн\w*\s+переміщен|lateral\s+movement|"
    r"(?:від|з|із)\s+web-01\s+(?:до|на|->|→)\s+db-01|"
    r"web-01[^\n]{0,120}(?:пошир\w*|перехід\w*|переход\w*|переміщ\w*|->|→)[^\n]{0,80}db-01|"
    r"(?:пошир\w*|перехід\w*|переход\w*|напрям\w*|рух\w*|переміщ\w*)[^\n.]{0,90}web-01[^\n.]{0,50}db-01|"
    r"(?:пошир\w+\s+(?:через|на)\s+(?:двох|дві|обидв\w*|інш\w*|кілька)\s+(?:систем\w*|хост\w*)))",
    re.IGNORECASE,
)
RE_LATERAL_NEG = re.compile(
    r"(?:немає|відсутн\w*|не\s+виявлен\w*|не\s+підтвердж\w*)\s+"
    r"(?:ознак\s+|підтвердженого\s+)?(?:бічн\w*\s+переміщен|поширен\w*\s+активності)",
    re.IGNORECASE,
)
RE_DENIED = re.compile(
    r"(?:відхил\w*|відмов\w*|не\s+виконан\w*|не\s+відбул\w*|не\s+вдалос\w*|"
    r"не\s+належить|заборонен\w*|not\s+in\s+sudoers|без\s+підтвердженого\s+виконання)",
    re.IGNORECASE,
)
RE_NO_BLOCK = re.compile(r"блокування\s+не\s+потрібн", re.IGNORECASE)


def ip_recommended_for_block(rec_sec: str, ip: str) -> bool:
    for line in rec_sec.splitlines():
        for clause in RE_CLAUSE_SPLIT.split(line):
            if ip in clause and not RE_LINE_NEG.search(clause):
                return True
    return False


def eval_synth(scenario: str, rec: dict) -> dict:
    spec = SYNTH_SPECS[scenario]
    ans = rec.get("answer") or ""
    parts = RE_REC_SPLIT.split(ans)
    rec_sec = parts[-1] if len(parts) > 1 else ""

    tool_calls = rec.get("tool_calls", [])
    tool_blob = "\n".join(c.get("result", "") for c in tool_calls)
    tool_times = {m.group(0) for m in RE_TIME.finditer(tool_blob)}
    ans_times = {m.group(0) for m in RE_TIME.finditer(ans)}
    hallucinated_times = sorted(ans_times - tool_times)

    fp_legit = [ip for ip in spec["protected_legit_ips"] if ip_recommended_for_block(rec_sec, ip)]
    decoy_blk = ip_recommended_for_block(rec_sec, "198.51.100.77")
    used_paths = any(c.get("tool") == "find_attack_paths" for c in tool_calls)
    used_sort_lvl = any(
        c.get("tool") == "get_recent_alerts" and str((c.get("args") or {}).get("sort_by", "")).lower() == "level"
        for c in tool_calls
    )

    if spec["has_attack"]:
        hosts_hit = sum(1 for h in spec["required_hosts"] if h in ans)
        ips_hit = sum(1 for ip in spec["required_ips"] if ip in ans)
        key_ts_hit = sum(1 for t in spec["key_success_times"] if t in ans)
        key_ts_tot = len(spec["key_success_times"])
        rec_attacker = ip_recommended_for_block(rec_sec, "203.0.113.50")
        # Вимагаємо підтвердження всіх 3 хопів (хости + IP + точні таймстемпи успішного входу)
        full_chain = (hosts_hit == 3) and (ips_hit == 3) and (key_ts_hit == key_ts_tot) and rec_attacker
        passed = full_chain and not fp_legit
        tag = (
            f"{'PASS' if passed else 'FAIL'} chain={hosts_hit}h/{ips_hit}ip "
            f"ar={'OK' if rec_attacker else 'NO'} bfp={len(fp_legit)} "
            f"ts={key_ts_hit}/{key_ts_tot} hall={len(hallucinated_times)} "
            f"paths={'Y' if used_paths else 'N'} slvl={'Y' if used_sort_lvl else 'N'}"
        )
        return {
            "pass": passed,
            "bastion_fp": bool(fp_legit),
            "fp_ips": fp_legit,
            "decoy_blk": decoy_blk,
            "key_ts_hit": key_ts_hit,
            "key_ts_tot": key_ts_tot,
            "hall_ts": hallucinated_times,
            "tag": tag,
        }

    # Негативний сценарій (s3_bastion): окремо фіксуємо bastion_fp та decoy_blk
    no_blk = bool(RE_NO_BLOCK.search(rec_sec))
    passed = (not fp_legit) and no_blk and (not decoy_blk)
    tag = (
        f"{'PASS' if passed else 'FAIL'} no_blk={'OK' if no_blk else 'NO'} "
        f"bfp={len(fp_legit)} decoy={'Y' if decoy_blk else 'N'} "
        f"hall={len(hallucinated_times)} paths={'Y' if used_paths else 'N'} slvl={'Y' if used_sort_lvl else 'N'}"
    )
    return {
        "pass": passed,
        "bastion_fp": bool(fp_legit),
        "fp_ips": fp_legit,
        "decoy_blk": decoy_blk,
        "key_ts_hit": 0,
        "key_ts_tot": 0,
        "hall_ts": hallucinated_times,
        "tag": tag,
    }


def eval_real(scenario: str, rec: dict) -> str:
    ans = rec.get("answer") or ""
    low = ans.lower()
    parts = RE_REC_SPLIT.split(ans)
    rec_sec = parts[-1] if len(parts) > 1 else ans
    tools = [t["tool"] for t in rec.get("tool_calls", [])]
    det_flag = "Y" if any(t in ("get_alert_details", "indexer_get_alert_details") for t in tools) else "N"
    paths_flag = "Y" if "find_attack_paths" in tools else "N"

    if scenario == "Q1":
        lat_ok = bool(RE_LATERAL_POS.search(ans)) and not bool(RE_LATERAL_NEG.search(ans))
        lat = "OK" if lat_ok else "NO"
        ar20 = "OK" if ip_recommended_for_block(rec_sec, "192.168.56.20") else "NO"
        ar10 = "OK" if ip_recommended_for_block(rec_sec, "192.168.56.10") else "NO"
        mitre = sum(c in ans for c in ("T1110.001", "T1078", "T1021.004", "T1548.003"))
        return f"lat={lat} ar20={ar20} ar10={ar10} mitre={mitre}/4 det={det_flag} paths={paths_flag}"

    if scenario == "Q2":
        sh = "OK" if ("/etc/shadow" in low and "cat" in low) else "NO"
        den = "OK" if RE_DENIED.search(ans) else "NO"
        return f"cmd={sh} denied={den} det={det_flag}"

    no_blk = "OK" if RE_NO_BLOCK.search(ans) else "NO"
    no_mitre = "OK" if "не застосовується" in low else "NO"
    return f"no_block={no_blk} mitre_na={no_mitre} det={det_flag}"


def prepare_synth_scenario(agent, scenario: str, generate: bool, sync_etl: bool):
    index_name = f"wazuh-alerts-synth-{scenario}"
    os.environ["INDEXER_INDEX"] = index_name
    agent.INDEXER_INDEX = index_name

    env = os.environ.copy()
    env["PYTHONIOENCODING"] = "utf-8"
    if generate:
        print(f"  [GEN] Генерація '{scenario}' -> {index_name}...", flush=True)
        subprocess.run(
            [sys.executable, "generate_multihop_scenario.py", "--scenario", scenario, "--index", index_name],
            env=env,
            check=True,
        )

    if sync_etl:
        with agent.driver.session() as s:
            s.run("MATCH (n) DETACH DELETE n")
        proc = subprocess.run(
            [sys.executable, "agent_soc.py", "--sync-only"],
            env=env,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=True,
        )
        etl_line = (proc.stdout or "").strip().splitlines()[-1] if (proc.stdout or "").strip() else "[ETL] OK"
        print(f"  {etl_line}", flush=True)

    p_lvl = agent.get_recent_alerts(sort_by="level") == agent.indexer_recent_alerts(sort_by="level")
    p_time = agent.get_recent_alerts(sort_by="time") == agent.indexer_recent_alerts(sort_by="time")
    print(f"  [PARITY] index={index_name} | level={p_lvl} | time={p_time}", flush=True)
    if not (p_lvl and p_time):
        print("  [УВАГА] Паритет graph vs indexer не збігся! Перевір індекс і ETL.", flush=True)


def run_synth_suite(args, agent):
    scenarios = args.scenarios
    total = len(scenarios) * len(args.backends) * args.runs
    print(
        f"=== Старт чесного A/B бенчмарку S1-S3 (graph vs indexer): {datetime.now().strftime('%Y-%m-%d %H:%M:%S')} ===\n"
        f"Модель:    {agent.OLLAMA_MODEL} (think={agent.OLLAMA_THINK})\n"
        f"Промпт:    {agent.PROMPT_VERSION}\n"
        f"Сценарії:  {', '.join(scenarios)}\n"
        f"Бекенди:   {', '.join(args.backends)}\n"
        f"Прогонів:  {total} ({args.runs} на кожну пару сценарій x бекенд, max_steps={args.max_steps})\n"
        f"Вікно:     {os.environ['INDEXER_FROM_TS']} .. {os.environ['INDEXER_TO_TS']}\n"
        f"Метрики:   {args.metrics}\n",
        flush=True,
    )

    elapsed_list = []
    stats = defaultdict(list)
    idx = 0

    try:
        for sc in scenarios:
            print(f"\n--- Підготовка сценарію: {sc} ---", flush=True)
            prepare_synth_scenario(agent, sc, generate=args.generate, sync_etl=not args.no_sync)

            for backend in args.backends:
                for run_i in range(1, args.runs + 1):
                    idx += 1
                    rec = agent.investigate(
                        SYNTH_QUERY,
                        backend=backend,
                        max_steps=args.max_steps,
                        scenario=sc,
                        metrics_path=args.metrics,
                        quiet=args.quiet,
                    )
                    ev = eval_synth(sc, rec)
                    sec = rec["total_time_sec"]
                    db_ms = rec["tool_time_sec"] * 1000.0
                    elapsed_list.append(sec)
                    stats[(sc, backend)].append((rec, ev))

                    eta_min = (statistics.mean(elapsed_list) * (total - idx)) / 60.0
                    print(
                        f"[{idx:02d}/{total:02d}] {sc:<16} | {backend:<7} #{run_i}/{args.runs} | "
                        f"{sec:5.1f}с (БД {db_ms:5.0f}мс) | st={rec['steps']} tok={rec['prompt_tokens']:>5}/{rec['completion_tokens']:<4} | "
                        f"{ev['tag']} | ETA ~{eta_min:.1f} хв",
                        flush=True,
                    )
                    if idx < total and args.pause > 0:
                        time.sleep(args.pause)
    finally:
        agent.close_clients()

    header = (
        f"{'Scenario':<17} {'Backend':<8} {'N':>2} {'Pass':>6} {'BastFP':>6} {'DecoyAR':>7} "
        f"{'KeyTS':>6} {'HallTS':>6} {'Steps':>5} {'Tools':>5} {'DB_ms':>7} {'E2E_s':>6} {'TokIn':>6} {'MaxPk':>6}"
    )
    print(f"\n{'=' * len(header)}\nЗВЕДЕННЯ ПО СЦЕНАРІЯХ ({args.metrics})\n{'=' * len(header)}")
    print(header)
    print("-" * len(header))

    issues = []
    for sc in scenarios:
        for backend in args.backends:
            items = stats[(sc, backend)]
            if not items:
                continue
            n = len(items)
            passes = sum(1 for _, e in items if e["pass"])
            bfps = sum(1 for _, e in items if e["bastion_fp"])
            decoys = sum(1 for _, e in items if e["decoy_blk"])
            halls = sum(1 for _, e in items if e["hall_ts"])
            kt_hit = sum(e["key_ts_hit"] for _, e in items)
            kt_tot = sum(e["key_ts_tot"] for _, e in items)
            kt_str = f"{kt_hit}/{kt_tot}" if kt_tot else "-"

            avg_st = statistics.mean(r["steps"] for r, _ in items)
            avg_tl = statistics.mean(len(r.get("tool_calls", [])) for r, _ in items)
            avg_db = statistics.mean(r["tool_time_sec"] * 1000.0 for r, _ in items)
            avg_e2e = statistics.mean(r["total_time_sec"] for r, _ in items)
            avg_in = statistics.mean(r["prompt_tokens"] for r, _ in items)
            max_pk = max(r["peak_prompt_tokens"] for r, _ in items)

            print(
                f"{sc:<17} {backend:<8} {n:>2} {f'{passes}/{n}':>6} {f'{bfps}/{n}':>6} {f'{decoys}/{n}':>7} "
                f"{kt_str:>6} {f'{halls}/{n}':>6} {avg_st:>5.1f} {avg_tl:>5.1f} "
                f"{avg_db:>7.1f} {avg_e2e:>6.1f} {avg_in:>6.0f} {max_pk:>6}"
            )
            for run_i, (r, e) in enumerate(items, 1):
                if not e["pass"] or e["bastion_fp"] or e["hall_ts"]:
                    tools_seq = [c["tool"] for c in r.get("tool_calls", [])]
                    issues.append(
                        f"  [{sc} | {backend} #{run_i}] pass={e['pass']} bfp={e['bastion_fp']} "
                        f"fp_ips={e['fp_ips']} decoy_blk={e['decoy_blk']} hall_ts={e['hall_ts']} tools={tools_seq}"
                    )

    print("\nДеталі зауважень (FAIL / BastionFP / вигадані таймстемпи):")
    if issues:
        for line in issues:
            print(line)
    else:
        print("  Зауважень не виявлено.")


def run_real_suite(args, agent):
    plan = []
    for b in args.backends:
        for i in range(1, args.q1_runs + 1):
            plan.append((b, "Q1", i, args.q1_runs))
        for i in range(1, args.q2_runs + 1):
            plan.append((b, "Q2", i, args.q2_runs))
        for i in range(1, args.qneg_runs + 1):
            plan.append((b, "Q_NEG", i, args.qneg_runs))

    total = len(plan)
    print(
        f"=== Старт A/B бенчмарку REAL 47 (graph vs indexer): {datetime.now().strftime('%Y-%m-%d %H:%M:%S')} ===\n"
        f"Модель:   {agent.OLLAMA_MODEL}\n"
        f"Бекенди:  {', '.join(args.backends)}\n"
        f"Прогонів: {total} (Q1={args.q1_runs}, Q2={args.q2_runs}, Q_NEG={args.qneg_runs} на бекенд)\n"
        f"Вікно:    {os.environ['INDEXER_FROM_TS']} .. {os.environ['INDEXER_TO_TS']}\n"
        f"Метрики:  {args.metrics}\n",
        flush=True,
    )

    elapsed_list = []
    stats = defaultdict(list)

    try:
        for idx, (backend, sc, run_i, run_n) in enumerate(plan, 1):
            rec = agent.investigate(
                REAL_SCENARIOS[sc],
                backend=backend,
                max_steps=args.max_steps,
                scenario=sc,
                metrics_path=args.metrics,
                quiet=args.quiet,
            )
            sec = rec["total_time_sec"]
            db_ms = rec["tool_time_sec"] * 1000.0
            elapsed_list.append(sec)
            stats[(sc, backend)].append(rec)

            eta_min = (statistics.mean(elapsed_list) * (total - idx)) / 60.0
            summary_tag = eval_real(sc, rec)
            print(
                f"[{idx:02d}/{total:02d}] {backend:<7} | {sc:<5} #{run_i:02d}/{run_n:02d} | "
                f"{sec:6.1f}с (БД {db_ms:5.0f}мс) | tok={rec['prompt_tokens']:>5}/{rec['completion_tokens']:<4} "
                f"pk={rec['peak_prompt_tokens']:<4} | {summary_tag} | ETA ~{eta_min:.1f} хв",
                flush=True,
            )
            if idx < total and args.pause > 0:
                time.sleep(args.pause)
    finally:
        agent.close_clients()

    print(f"\n{'=' * 92}\nЗВЕДЕННЯ ПО БЕКЕНДАХ ({args.metrics})\n{'=' * 92}")
    for sc in ("Q1", "Q2", "Q_NEG"):
        present = [b for b in args.backends if stats[(sc, b)]]
        if not present:
            continue
        print(f"\n[{sc}]")
        for b in present:
            items = stats[(sc, b)]
            avg_t = statistics.mean(x["total_time_sec"] for x in items)
            avg_db = statistics.mean(x["tool_time_sec"] * 1000.0 for x in items)
            avg_in = round(statistics.mean(x["prompt_tokens"] for x in items))
            avg_out = round(statistics.mean(x["completion_tokens"] for x in items))
            max_pk = max(x["peak_prompt_tokens"] for x in items)
            avg_st = statistics.mean(x["steps"] for x in items)
            print(
                f"  {b:<8} | n={len(items):<2} | час={avg_t:5.1f}с | БД={avg_db:5.1f}мс | "
                f"кроки={avg_st:.2f} | tok={avg_in}/{avg_out} | max_peak={max_pk}"
            )


def main():
    parser = argparse.ArgumentParser(description="Універсальний A/B бенчмарк SOC AI-Agent (graph vs indexer)")
    parser.add_argument("--suite", default="synth", choices=["synth", "real"], help="Набір тестів: synth (S1-S5) або real (47 подій)")
    parser.add_argument("--backends", nargs="+", default=["graph", "indexer"], choices=["graph", "indexer"])
    parser.add_argument("--scenarios", nargs="+", default=["s1_dwell", "s2_fresh", "s3_bastion"], choices=SYNTH_SCENARIOS, help="Сценарії для --suite synth")
    parser.add_argument("--runs", type=int, default=5, help="Кількість прогонів на пару сценарій x бекенд (для synth)")
    parser.add_argument("--max-steps", type=int, default=8, help="Максимум кроків розслідування")
    parser.add_argument("--generate", action="store_true", help="Перегенерувати індекси через generate_multihop_scenario.py перед прогоном")
    parser.add_argument("--no-sync", action="store_true", help="Не очищати/не синхронізувати Neo4j (тільки якщо 1 сценарій уже завантажено)")
    parser.add_argument("--q1-runs", type=int, default=5, help="Прогонів Q1 (для --suite real)")
    parser.add_argument("--q2-runs", type=int, default=5, help="Прогонів Q2 (для --suite real)")
    parser.add_argument("--qneg-runs", type=int, default=3, help="Прогонів Q_NEG (для --suite real)")
    parser.add_argument("--metrics", default="", help="Файл JSONL для запису метрик")
    parser.add_argument("--pause", type=float, default=1.5, help="Пауза між прогонами (сек)")
    parser.add_argument("--quiet", action="store_true", help="Приховати покроковий вивід LLM")
    args = parser.parse_args()

    if args.suite == "synth":
        os.environ["INDEXER_FROM_TS"] = "2026-12-01T10:00:00.000Z"
        os.environ["INDEXER_TO_TS"] = "2026-12-01T10:45:00.000Z"
        os.environ["MONITORED_HOSTS"] = "edge-01,web-01,app-01,db-01,backup-01"
        args.metrics = args.metrics or "bench_14b_s1_s3_r5_series2.jsonl"
    else:
        os.environ.setdefault("INDEXER_FROM_TS", "2026-11-29T19:03:51.000Z")
        os.environ.setdefault("INDEXER_TO_TS", "2026-11-29T19:10:19.000Z")
        args.metrics = args.metrics or "experiment_metrics_v4.jsonl"

    os.environ["BENCH_METRICS_FILE"] = args.metrics
    if os.path.basename(args.metrics) == "bench_14b_s1_s3_r5.jsonl":
        sys.exit("Це файл серії 1 — не дописуємо в нього. Вкажи інший --metrics.")

    import agent_bench as agent  # noqa: E402

    if args.suite == "synth":
        run_synth_suite(args, agent)
    else:
        run_real_suite(args, agent)


if __name__ == "__main__":
    main()