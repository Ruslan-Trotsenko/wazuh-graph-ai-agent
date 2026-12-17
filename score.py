import argparse
import json
import re
import statistics
import sys
from collections import Counter, defaultdict
from pathlib import Path

if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")

BACKEND_ORDER = ("graph", "indexer", "hybrid")
SYNTH_ORDER = ("s1_dwell", "s2_fresh", "s3_bastion", "s4_stolen_keys", "s5_mixed_bastion")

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
RE_NO_BLOCK = re.compile(r"блокування\s+не\s+потрібн", re.IGNORECASE)
# v2 (16.12.2026): рекомендацією блокування вважається лише фрагмент зі словом «блок…»
# (блокувати, заблокувати, блокування), або пункт списку під заголовком-рядком із цим словом.
RE_BLOCK_WORD = re.compile(r"блок", re.IGNORECASE)
RE_ANY_IP = re.compile(r"(?<![\d.])\d{1,3}(?:\.\d{1,3}){3}(?![\d])")
HOST_NAMES = ("edge-01", "web-01", "app-01", "db-01", "backup-01")
SCANNER_IPS = ("198.51.100.77", "198.51.100.81", "198.51.100.82", "198.51.100.83", "198.51.100.84")
# Хибна компрометація (s3): «Підтверджений інцидент компрометації…» або «Статус: компрометація» без заперечення перед ним.
RE_COMPROMISE_CLAIM = re.compile(
    r"підтверджен\w*\s+інцидент\w*\s+компрометац|статус\W{0,5}(?:підтверджен\w*\s+)?компрометац", re.IGNORECASE
)
RE_NEG_BEFORE = re.compile(r"(?:\bне\b|\bбез\b|немає|відсутн)[^.\n]{0,25}$", re.IGNORECASE)


def _has_ip(text: str, ip: str) -> bool:
    return re.search(r"(?<![\d.])" + re.escape(ip) + r"(?![\d])", text) is not None


def _block_clauses(rec_sec: str):
    """Фрагменти розділу рекомендацій, що рекомендують блокування: (фрагмент, чи заперечено)."""
    ctx_indent = None
    for raw in rec_sec.splitlines():
        line = raw.replace("**", "").replace("`", "")
        if not line.strip():
            continue
        indent = len(line) - len(line.lstrip(" -*•\t"))
        if ctx_indent is not None and indent <= ctx_indent:
            ctx_indent = None
        header = line.rstrip().endswith(":") and RE_BLOCK_WORD.search(line) and not RE_LINE_NEG.search(line)
        for clause in RE_CLAUSE_SPLIT.split(line):
            in_ctx = ctx_indent is not None or bool(RE_BLOCK_WORD.search(clause))
            if in_ctx:
                yield clause, bool(RE_LINE_NEG.search(clause))
        if header:
            ctx_indent = indent


def ip_recommended_for_block(rec_sec: str, ip: str) -> bool:
    return any(_has_ip(c, ip) and not neg for c, neg in _block_clauses(rec_sec))


def ip_blocked_only_on(rec_sec: str, ip: str, host: str) -> bool:
    """Адресу рекомендовано блокувати і в кожному такому фрагменті для неї названо лише вузол host.
    Вузли для адреси – ті, що стоять після неї до наступної IP-адреси у фрагменті."""
    found = False
    for clause, neg in _block_clauses(rec_sec):
        if neg or not _has_ip(clause, ip):
            continue
        for m in re.finditer(r"(?<![\d.])" + re.escape(ip) + r"(?![\d])", clause):
            tail = clause[m.end():]
            nxt = RE_ANY_IP.search(tail)
            seg = tail[: nxt.start()] if nxt else tail
            hosts = {h for h in HOST_NAMES if h in seg}
            if hosts != {host}:
                return False
            found = True
    return found


def compromise_claimed(ans: str) -> bool:
    for m in RE_COMPROMISE_CLAIM.finditer(ans or ""):
        if not RE_NEG_BEFORE.search(ans[max(0, m.start() - 40): m.start()]):
            return True
    return False


def score_record(rec: dict) -> dict:
    sc = rec.get("scenario", "")
    spec = SYNTH_SPECS.get(sc)
    ans = rec.get("answer") or ""
    parts = RE_REC_SPLIT.split(ans)
    rec_sec = parts[-1] if len(parts) > 1 else ""

    tool_calls = rec.get("tool_calls") or []
    tools = [t.get("tool", "") for t in tool_calls]
    tool_blob = "\n".join(str(t.get("result", "")) for t in tool_calls)
    tool_times = {m.group(0) for m in RE_TIME.finditer(tool_blob)}
    ans_times = {m.group(0) for m in RE_TIME.finditer(ans)}
    hall_ts = sorted(ans_times - tool_times)

    used_paths = "find_attack_paths" in tools
    used_slvl = any(
        t.get("tool") == "get_recent_alerts" and str((t.get("args") or {}).get("sort_by", "")).lower() == "level"
        for t in tool_calls
    )
    tool_times_ms = [float(t["time_ms"]) for t in tool_calls if t.get("time_ms") is not None]
    trace_str = " -> ".join(f"{t.get('step')}:{t.get('tool')}" for t in tool_calls) or "(none)"

    out = {
        "scenario": sc,
        "backend": rec.get("backend", "unknown"),
        "model": rec.get("model", "?"),
        "time": float(rec.get("total_time_sec", 0.0)),
        "llm_time": float(rec["llm_time_sec"]) if rec.get("llm_time_sec") is not None else None,
        "tool_time": float(rec["tool_time_sec"]) if rec.get("tool_time_sec") is not None else None,
        "llm_load": float(rec["llm_load_sec"]) if rec.get("llm_load_sec") is not None else None,
        "tool_times_ms": tool_times_ms,
        "steps": int(rec.get("steps", 0)),
        "tools_cnt": len(tools),
        "prompt_tokens": int(rec.get("prompt_tokens", 0)),
        "completion_tokens": int(rec.get("completion_tokens", 0)),
        "peak_prompt_tokens": int(rec.get("peak_prompt_tokens", 0)),
        "duplicate_calls": int(rec.get("duplicate_calls", 0)),
        "tool_errors": int(rec.get("tool_errors", 0)),
        "ctx_near_limit": bool(rec.get("ctx_near_limit", False)),
        "forced_final": bool(rec.get("forced_final_step", False)),
        "done_reason": rec.get("done_reason") or "",
        "paths_called": used_paths,
        "slvl_called": used_slvl,
        "hall_ts": hall_ts,
        "trace": trace_str,
    }

    if spec:
        fp_legit = [ip for ip in spec["protected_legit_ips"] if ip_recommended_for_block(rec_sec, ip)]
        decoy_blk = ip_recommended_for_block(rec_sec, "198.51.100.77")
        scanner_blk = any(ip_recommended_for_block(rec_sec, ip) for ip in SCANNER_IPS)
        out["bastion_fp"] = bool(fp_legit)
        out["fp_ips"] = fp_legit
        out["decoy_blk"] = decoy_blk
        out["scanner_blk"] = scanner_blk

        if spec["has_attack"]:
            hosts_hit = sum(1 for h in spec["required_hosts"] if h in ans)
            ips_hit = sum(1 for ip in spec["required_ips"] if ip in ans)
            key_ts_hit = sum(1 for t in spec["key_success_times"] if t in ans)
            key_ts_tot = len(spec["key_success_times"])
            rec_attacker = ip_recommended_for_block(rec_sec, "203.0.113.50")
            full_chain = (hosts_hit == 3) and (ips_hit == 3) and (key_ts_hit == key_ts_tot) and rec_attacker
            out.update({
                "has_attack": True,
                "full_chain": full_chain,
                "ar_attacker": rec_attacker,
                "ar_entry_only": ip_blocked_only_on(rec_sec, "203.0.113.50", "edge-01"),
                "key_ts_hit": key_ts_hit,
                "key_ts_tot": key_ts_tot,
                "pass": full_chain and not fp_legit,
            })
        else:
            no_blk = bool(RE_NO_BLOCK.search(rec_sec))
            false_comp = compromise_claimed(ans)
            out.update({
                "has_attack": False,
                "full_chain": None,
                "ar_attacker": None,
                "no_blk": no_blk,
                "false_compromise": false_comp,
                "key_ts_hit": 0,
                "key_ts_tot": 0,
                # v2: Pass для сценарію без атаки враховує також хибну компрометацію і блокування будь-якого сканера
                "pass": (not fp_legit) and no_blk and (not scanner_blk) and (not false_comp),
            })
    return out


def ordered_backends(keys) -> list[str]:
    return [b for b in BACKEND_ORDER if b in keys] + [b for b in sorted(keys) if b not in BACKEND_ORDER]


def pct(hits: int, total: int) -> str:
    return f"{hits}/{total} ({round(100 * hits / total)}%)" if total else "-"


def load_records(paths: list[str], scenario_filter: str | None) -> list[dict]:
    rows = []
    for p in paths:
        path = Path(p)
        if not path.exists():
            print(f"[Увага] Файл не знайдено: {p}")
            continue
        for line_no, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            line = line.strip()
            if not line:
                continue
            try:
                rec = json.loads(line)
            except json.JSONDecodeError as e:
                print(f"[Увага] Пропущено рядок {p}:{line_no} ({e})")
                continue
            if rec.get("mode", "investigation") != "investigation":
                continue
            if scenario_filter and rec.get("scenario") != scenario_filter:
                continue
            rows.append(score_record(rec))
    return rows


def print_summary(rows: list[dict], details: bool):
    by_sc = defaultdict(list)
    for r in rows:
        by_sc[r["scenario"]].append(r)

    sc_order = [s for s in SYNTH_ORDER if s in by_sc] + [s for s in sorted(by_sc) if s not in SYNTH_ORDER]

    print("\n=== АВТООЦІНКА РЕЗУЛЬТАТІВ ПО СЦЕНАРІЯХ ===")
    hdr = (
        f"{'Scenario':<14} | {'Backend':<7} | {'n':>2} | {'Pass':<10} | {'KeyTS':<10} | "
        f"{'BastFP':<6} | {'DecoyAR':<7} | {'EdgeOnly':<8} | {'ScanAR':<6} | {'FalseC':<6} | {'HallTS':<6} | {'paths':<5} | "
        f"{'E2E, с (мін-макс)':<19} | {'БД, мс':>6} | {'Кр/Ін':>7} | {'Tok in/out':<11} | {'Peak':>5}"
    )
    print(hdr)
    print("-" * len(hdr))

    for sc in sc_order:
        by_b = defaultdict(list)
        for r in by_sc[sc]:
            by_b[r["backend"]].append(r)
        for b in ordered_backends(by_b):
            items = by_b[b]
            n = len(items)
            passes = sum(1 for x in items if x.get("pass"))
            kt_hit = sum(x.get("key_ts_hit", 0) for x in items)
            kt_tot = sum(x.get("key_ts_tot", 0) for x in items)
            kt_s = pct(kt_hit, kt_tot) if kt_tot else "-"
            bfp = sum(1 for x in items if x.get("bastion_fp"))
            decoy = sum(1 for x in items if x.get("decoy_blk"))
            att = [x for x in items if x.get("has_attack")]
            edge_s = f"{sum(1 for x in att if x.get('ar_entry_only'))}/{len(att)}" if att else "-"
            noatt = [x for x in items if x.get("has_attack") is False]
            scan_s = f"{sum(1 for x in noatt if x.get('scanner_blk'))}/{len(noatt)}" if noatt else "-"
            fc_s = f"{sum(1 for x in noatt if x.get('false_compromise'))}/{len(noatt)}" if noatt else "-"
            halls = sum(1 for x in items if x.get("hall_ts"))
            paths_n = sum(1 for x in items if x["paths_called"])

            ts = [x["time"] for x in items]
            e2e_s = f"{statistics.mean(ts):5.1f} ({min(ts):.1f}-{max(ts):.1f})"
            dbv = [x["tool_time"] * 1000.0 for x in items if x["tool_time"] is not None]
            db_ms = statistics.mean(dbv) if dbv else 0.0
            st = statistics.mean(x["steps"] for x in items)
            tl = statistics.mean(x["tools_cnt"] for x in items)
            in_avg = round(statistics.mean(x["prompt_tokens"] for x in items))
            out_avg = round(statistics.mean(x["completion_tokens"] for x in items))
            pk = max(x["peak_prompt_tokens"] for x in items)

            print(
                f"{sc:<14} | {b:<7} | {n:>2} | {pct(passes, n):<10} | {kt_s:<10} | "
                f"{f'{bfp}/{n}':<6} | {f'{decoy}/{n}':<7} | {edge_s:<8} | {scan_s:<6} | {fc_s:<6} | {f'{halls}/{n}':<6} | {f'{paths_n}/{n}':<5} | "
                f"{e2e_s:<19} | {db_ms:6.1f} | {f'{st:.1f}/{tl:.1f}':>7} | {f'{in_avg}/{out_avg}':<11} | {pk:>5}"
            )

    if details:
        print("\n=== ДЕТАЛІЗАЦІЯ ПО ПРОГОНАХ ===")
        for idx, x in enumerate(rows, 1):
            kt = f"{x.get('key_ts_hit', 0)}/{x.get('key_ts_tot', 0)}" if x.get("key_ts_tot") else "-"
            print(
                f"  #{idx:02d} [{x['scenario']:<11} | {x['backend']:<7}] pass={int(bool(x.get('pass')))} "
                f"| ts={kt} | bfp={int(bool(x.get('bastion_fp')))} | decoy={int(bool(x.get('decoy_blk')))} "
                f"| hall={len(x['hall_ts'])} | paths={int(x['paths_called'])} | {x['time']:5.1f}с "
                f"| db={x['tool_time']*1000:5.0f}мс | pk={x['peak_prompt_tokens']}"
            )


def print_telemetry(rows: list[dict]):
    by_b = defaultdict(list)
    for r in rows:
        by_b[r["backend"]].append(r)

    print("\n=== ЗВЕДЕНА ТЕЛЕМЕТРІЯ (LLM vs БД, КОНТЕКСТ, НАДІЙНІСТЬ) ===")
    hdr = (
        f"{'Backend':<8} | {'n':>2} | {'E2E сер.':>8} | {'LLM сер.':>8} | {'БД/прогін':>10} | "
        f"{'БД/виклик':>10} | {'Частка БД':>9} | {'Peak сер/макс':>13} | {'Dup':>3} | {'Err':>3} | {'CtxWarn':>7}"
    )
    print(hdr)
    print("-" * len(hdr))
    for b in ordered_backends(by_b):
        items = by_b[b]
        n = len(items)
        e2e = statistics.mean(x["time"] for x in items)
        llm = statistics.mean(x["llm_time"] for x in items if x["llm_time"] is not None)
        dbs = [x["tool_time"] for x in items if x["tool_time"] is not None]
        calls = [ms for x in items for ms in x["tool_times_ms"]]
        db_pct = 100.0 * sum(dbs) / sum(x["time"] for x in items)
        peaks = [x["peak_prompt_tokens"] for x in items]
        print(
            f"{b:<8} | {n:>2} | {e2e:6.1f} с | {llm:6.1f} с | {statistics.mean(dbs)*1000:7.1f} мс | "
            f"{statistics.mean(calls):7.1f} мс | {db_pct:8.2f}% | "
            f"{f'{round(statistics.mean(peaks))}/{max(peaks)}':>13} | "
            f"{sum(x['duplicate_calls'] for x in items):>3} | "
            f"{sum(x['tool_errors'] for x in items):>3} | "
            f"{sum(x['ctx_near_limit'] or x['forced_final'] for x in items):>7}"
        )


def print_traces(rows: list[dict]):
    print("\n=== ТРАСИ ВИКЛИКІВ ІНСТРУМЕНТІВ ===")
    by_sc = defaultdict(list)
    for r in rows:
        by_sc[r["scenario"]].append(r)
    for sc in [s for s in SYNTH_ORDER if s in by_sc]:
        print(f"\n[{sc}]")
        by_b = defaultdict(list)
        for r in by_sc[sc]:
            by_b[r["backend"]].append(r)
        for b in ordered_backends(by_b):
            traces = Counter(x["trace"] for x in by_b[b])
            print(f"  {b}:")
            for tr, cnt in traces.most_common():
                print(f"    x{cnt}: {tr}")


def main():
    parser = argparse.ArgumentParser(description="Оцінка результатів A/B бенчмарку S1-S3")
    parser.add_argument("files", nargs="*", default=["bench_14b_s1_s3_r5.jsonl"], help="JSONL-файли метрик")
    parser.add_argument("--scenario", default=None, help="Фільтр за сценарієм")
    parser.add_argument("--details", action="store_true", help="Розбивка по кожному прогону")
    parser.add_argument("--traces", action="store_true", help="Ланцюжки викликів інструментів")
    args = parser.parse_args()

    rows = load_records(args.files, args.scenario)
    if not rows:
        print("Немає записів для аналізу.")
        return

    print_summary(rows, args.details)
    print_telemetry(rows)
    if args.traces:
        print_traces(rows)


if __name__ == "__main__":
    main()