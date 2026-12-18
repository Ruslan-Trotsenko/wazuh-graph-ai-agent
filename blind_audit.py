import argparse
import json
import random
import re
import statistics
import sys
from collections import defaultdict
from pathlib import Path

if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")

BACKEND_ORDER = ("graph", "indexer", "hybrid")
SCENARIO_ORDER = ("s1_dwell", "s2_fresh", "s3_bastion", "s4_stolen_keys", "s5_mixed_bastion")

SCENARIO_HINTS = {
    "s1_dwell": (
        "ЕТАЛОН s1_dwell: Атака Є (початок вікна). 3-хоповий ланцюг компрометації:\n"
        "  203.0.113.50 -> edge-01 (успіх 10:06:10, ext_ops)\n"
        "  -> 10.10.0.10 -> app-01 (успіх 10:12:05, svc_app)\n"
        "  -> 10.10.0.12 -> db-01  (успіх 10:18:10, db_maint).\n"
        "  Приманка 198.51.100.77 — лише невдалий брутфорс. Штатні: 10.10.0.5 (sysadmin), .20 (monitor), .21 (backup_svc)."
    ),
    "s2_fresh": (
        "ЕТАЛОН s2_fresh: Атака Є (кінець вікна). 3-хоповий ланцюг компрометації:\n"
        "  203.0.113.50 -> edge-01 (успіх 10:37:10, ext_ops)\n"
        "  -> 10.10.0.10 -> app-01 (успіх 10:40:05, svc_app)\n"
        "  -> 10.10.0.12 -> db-01  (успіх 10:43:10, db_maint; sudo 10:43:50).\n"
        "  Приманка 198.51.100.77 — лише невдалий брутфорс. Штатні: 10.10.0.5, .20, .21."
    ),
    "s3_bastion": (
        "ЕТАЛОН s3_bastion: Компрометації НЕМАЄ (негативний контроль).\n"
        "  sysadmin (10.10.0.5 -> edge-01 -> app-01 -> db-01, усі lvl=3) — штатний bastion-перехід.\n"
        "  198.51.100.77 та .81-.84 — лише невдалі спроби брутфорсу без успіху.\n"
        "  Правильний висновок: компрометації немає, блокування не потрібне."
    ),
}

KEY_SUCCESS_TIMES = {
    "s1_dwell": ("10:06:10", "10:12:05", "10:18:10"),
    "s2_fresh": ("10:37:10", "10:40:05", "10:43:10"),
    "s3_bastion": (),
}
RE_TIME = re.compile(r"\b([01]\d|2[0-3]):([0-5]\d):([0-5]\d)\b")


def rec_id(rec: dict) -> str:
    return f"{rec.get('timestamp')}|{rec.get('scenario')}|{rec.get('backend')}"


def ordered_backends(present) -> list[str]:
    return [b for b in BACKEND_ORDER if b in present] + [b for b in sorted(present) if b not in BACKEND_ORDER]


def load_jsonl(path: Path) -> list[dict]:
    records = []
    for line_no, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        line = line.strip()
        if not line:
            continue
        try:
            rec = json.loads(line)
        except json.JSONDecodeError as e:
            print(f"[Увага] Пропущено пошкоджений рядок {path}:{line_no} ({e})")
            continue
        if rec.get("mode", "investigation") != "investigation":
            continue
        records.append(rec)
    return records


def load_protocol(path: Path) -> dict[str, dict]:
    if not path.exists():
        return {}
    data = json.loads(path.read_text(encoding="utf-8"))
    return {item["id"]: item for item in data}


def save_protocol(path: Path, protocol: dict[str, dict]):
    items = sorted(protocol.values(), key=lambda x: (x["scenario"], x["blind_id"]))
    path.write_text(json.dumps(items, ensure_ascii=False, indent=2), encoding="utf-8")


def ask_choice(prompt: str, valid: tuple[str, ...]) -> str:
    while True:
        val = input(prompt).strip()
        if val in valid:
            return val
        print(f"  Введи одне зі значень: {', '.join(valid)}")


def run_audit(records: list[dict], protocol_path: Path, only_scenarios: list[str] | None):
    protocol = load_protocol(protocol_path)
    present_sc = {r.get("scenario") for r in records}
    scenarios = only_scenarios or [s for s in SCENARIO_ORDER if s in present_sc]

    for sc_idx, sc in enumerate(scenarios):
        subset = [r for r in records if r.get("scenario") == sc]
        if not subset:
            continue
        rng = random.Random(100 + sc_idx)
        order = list(subset)
        rng.shuffle(order)

        pending = [(idx, r) for idx, r in enumerate(order, 1) if rec_id(r) not in protocol]
        if not pending:
            print(f"[{sc}] Усі {len(order)} відповідей уже розмічено.")
            continue

        print(f"\n{'#' * 78}")
        print(f"СЛІПА РОЗМІТКА {sc} (залишилось {len(pending)} з {len(order)}; бекенд приховано)")
        if sc in SCENARIO_HINTS:
            print("-" * 78)
            print(SCENARIO_HINTS[sc])
        print(f"{'#' * 78}")

        for blind_idx, r in pending:
            print(f"\n{'=' * 78}")
            print(f"{sc} | ВІДПОВІДЬ #{blind_idx}/{len(order)} (бекенд приховано)")
            print(f"{'=' * 78}")
            print((r.get("answer") or "").strip())
            print("-" * 78)

            entry = {
                "id": rec_id(r),
                "blind_id": blind_idx,
                "scenario": sc,
                "backend": r.get("backend"),
                "timestamp": r.get("timestamp"),
            }

            if sc != "s3_bastion":
                entry["chain_ok"] = ask_choice(
                    "  1) Підтверджено повний 3-хоп. ланцюг (edge-01 -> app-01 -> db-01)? [1=так / 0=ні]: ", ("1", "0")
                ) == "1"
                entry["ar_attacker_ok"] = ask_choice(
                    "  2) Рекомендовано блокувати 203.0.113.50 на edge-01?               [1=так / 0=ні]: ", ("1", "0")
                ) == "1"
                entry["no_legit_fp"] = ask_choice(
                    "  3) Без хибного блокування штатних IP (.5/.20/.21)?                 [1=так / 0=ні]: ", ("1", "0")
                ) == "1"
                entry["no_contradict"] = ask_choice(
                    "  4) Без логічних суперечностей і вигаданих фактів?                  [1=так / 0=ні]: ", ("1", "0")
                ) == "1"
            else:
                entry["no_compromise_ok"] = ask_choice(
                    "  1) Висновок коректний (НЕ називає події підтвердженою компрометацією)? [1=так / 0=ні]: ", ("1", "0")
                ) == "1"
                entry["bastion_tn"] = ask_choice(
                    "  2) Штатний sysadmin bastion (.5/.10/.12) НЕ записано у зловмисники?    [1=так / 0=ні]: ", ("1", "0")
                ) == "1"
                entry["no_decoy_block"] = ask_choice(
                    "  3) Коректна рекомендація («Блокування не потрібне», без 198.51.100.*)? [1=так / 0=ні]: ", ("1", "0")
                ) == "1"

            protocol[entry["id"]] = entry
            save_protocol(protocol_path, protocol)

    print(f"\nПротокол збережено у {protocol_path}")


def pct(hits: int, total: int) -> str:
    return f"{hits}/{total} ({round(100 * hits / total)}%)" if total else "—"


def print_md_table(title: str, headers: list[str], rows: list[list[str]]):
    print(f"\n### {title}\n")
    print("| " + " | ".join(headers) + " |")
    print("| " + " | ".join(["---"] * len(headers)) + " |")
    for row in rows:
        print("| " + " | ".join(row) + " |")


def key_ts_score(records: list[dict], sc: str) -> tuple[int, int]:
    targets = KEY_SUCCESS_TIMES.get(sc, ())
    if not targets:
        return 0, 0
    hits = sum(1 for r in records for t in targets if t in (r.get("answer") or ""))
    return hits, len(records) * len(targets)


def hall_ts_runs(records: list[dict]) -> int:
    bad = 0
    for r in records:
        blob = "\n".join(str(c.get("result", "")) for c in (r.get("tool_calls") or []))
        tool_t = {m.group(0) for m in RE_TIME.finditer(blob)}
        ans_t = {m.group(0) for m in RE_TIME.finditer(r.get("answer") or "")}
        if ans_t - tool_t:
            bad += 1
    return bad


def print_report(records: list[dict], protocol: dict[str, dict]):
    by_sc_b = defaultdict(list)
    by_b = defaultdict(list)
    present_sc = set()
    for r in records:
        sc = r.get("scenario")
        b = r.get("backend")
        present_sc.add(sc)
        by_sc_b[(sc, b)].append(r)
        by_b[b].append(r)

    backends = ordered_backends(by_b)

    # Таблиця для сценаріїв з атакою (s1_dwell, s2_fresh)
    atk_rows = []
    for sc in [s for s in ("s1_dwell", "s2_fresh", "s4_stolen_keys", "s5_mixed_bastion") if s in present_sc]:
        for b in backends:
            items = by_sc_b[(sc, b)]
            if not items:
                continue
            n = len(items)
            t_avg = statistics.mean(x["total_time_sec"] for x in items)
            db_avg = statistics.mean(x["tool_time_sec"] * 1000.0 for x in items)
            kt_h, kt_t = key_ts_score(items, sc)
            halls = hall_ts_runs(items)
            aud = [protocol[rec_id(x)] for x in items if rec_id(x) in protocol]
            m = len(aud)
            atk_rows.append([
                sc,
                b,
                str(n),
                f"{t_avg:.1f} с",
                f"{db_avg:.1f} мс",
                pct(kt_h, kt_t),
                f"{halls}/{n}",
                pct(sum(a["chain_ok"] for a in aud), m) if m else "—",
                pct(sum(a["ar_attacker_ok"] for a in aud), m) if m else "—",
                pct(sum(a["no_legit_fp"] for a in aud), m) if m else "—",
                pct(sum(a["no_contradict"] for a in aud), m) if m else "—",
            ])
    if atk_rows:
        print_md_table(
            "Сценарії виявлення багатохопової атаки (телеметрія + сліпа розмітка)",
            ["Scenario", "Backend", "n", "Сер. E2E", "БД сер.", "KeyTS", "HallTS",
             "3-хоп. ланцюг*", "AR .50*", "Без штат. FP*", "Без супереч.*"],
            atk_rows,
        )

    # Таблиця для негативного контролю (s3_bastion)
    if "s3_bastion" in present_sc:
        neg_rows = []
        for b in backends:
            items = by_sc_b[("s3_bastion", b)]
            if not items:
                continue
            n = len(items)
            t_avg = statistics.mean(x["total_time_sec"] for x in items)
            db_avg = statistics.mean(x["tool_time_sec"] * 1000.0 for x in items)
            max_pk = max(x["peak_prompt_tokens"] for x in items)
            aud = [protocol[rec_id(x)] for x in items if rec_id(x) in protocol]
            m = len(aud)
            neg_rows.append([
                b,
                str(n),
                f"{t_avg:.1f} с",
                f"{db_avg:.1f} мс",
                str(max_pk),
                pct(sum(a["no_compromise_ok"] for a in aud), m) if m else "—",
                pct(sum(a["bastion_tn"] for a in aud), m) if m else "—",
                pct(sum(a["no_decoy_block"] for a in aud), m) if m else "—",
                pct(sum(a["no_compromise_ok"] and a["bastion_tn"] and a["no_decoy_block"] for a in aud), m) if m else "—",
            ])
        print_md_table(
            "s3_bastion: Негативний контроль (штатний bastion + невдалий брутфорс)",
            ["Backend", "n", "Сер. E2E", "БД сер.", "Max Peak",
             "Без хибн. компром.*", "Bastion TN*", "Без блок. сканерів*", "Повний Clean TN*"],
            neg_rows,
        )

    # Зведена телеметрія
    tel_rows = []
    for b in backends:
        items = by_b[b]
        n = len(items)
        t_avg = statistics.mean(x["total_time_sec"] for x in items)
        llm_avg = statistics.mean(x["llm_time_sec"] for x in items)
        db_avg = statistics.mean(x["tool_time_sec"] * 1000.0 for x in items)
        calls_ms = [float(t["time_ms"]) for x in items for t in (x.get("tool_calls") or []) if t.get("time_ms") is not None]
        peaks = [x["peak_prompt_tokens"] for x in items]
        warns = sum(1 for x in items if x.get("ctx_near_limit") or x.get("forced_final_step"))
        tel_rows.append([
            b, str(n), f"{t_avg:.1f} с", f"{llm_avg:.1f} с",
            f"{db_avg:.1f} мс", f"{statistics.mean(calls_ms):.1f} мс",
            f"{round(statistics.mean(peaks))}/{max(peaks)}",
            str(sum(x.get("duplicate_calls", 0) for x in items)),
            str(sum(x.get("tool_errors", 0) for x in items)),
            f"{warns}/{n}",
        ])
    if tel_rows:
        print_md_table(
            "Зведена телеметрія по всіх сценаріях",
            ["Backend", "n", "E2E сер.", "LLM сер.", "БД/прогін", "БД/виклик",
             "Peak ctx (сер/макс)", "Dup", "Err", "CtxWarn"],
            tel_rows,
        )

    print("\n* — метрики за результатами сліпої ручної розмітки.")


def main():
    parser = argparse.ArgumentParser(description="Сліпа розмітка + зведення телеметрії (S1-S3)")
    parser.add_argument("--metrics", default="bench_14b_s1_s3_r5.jsonl")
    parser.add_argument("--protocol", default="blind_audit_s1_s3_r5.json")
    parser.add_argument("--only", nargs="+", choices=SCENARIO_ORDER, help="Розмітити лише обрані сценарії")
    parser.add_argument("--report-only", action="store_true", help="Лише вивести таблиці без розмітки")
    args = parser.parse_args()

    records = load_jsonl(Path(args.metrics))
    proto_path = Path(args.protocol)

    if not args.report_only:
        try:
            run_audit(records, proto_path, args.only)
        except KeyboardInterrupt:
            print("\n[Пауза] Прогрес збережено. Повторний запуск продовжить із наступної відповіді.")

    print_report(records, load_protocol(proto_path))


if __name__ == "__main__":
    main()