#!/usr/bin/env python3
"""
Self-contained paired A/B performance regression gate for virtual360-io/rubun PRs.

Runs on an isolated synthetic Rails 8.1 app (bench/ci_rails_app) with ZERO access
to external/proprietary repositories. Compares `base` vs `head` rubun builds in
interleaved paired rounds (base->head, head->base, ...) on the same machine,
plus a CRuby + YJIT reference run.

Measures and gates:
  - Compile time: cold -O 3, warm --cache-dir full hit, and 1-file incremental
  - HTTP production routes (Puma -t 1:1 -w 0, +YJIT): cpu_ms/req, RPS, p50, p95, parity
  - Boot time & Peak/Steady RSS (VmHWM/VmRSS on Linux, proc_pid_rusage on macOS)
  - Integration/Model Minitest suite (RAILS_ENV=test, --disable-yjit)

Exit code 0 = PASS (no regression beyond thresholds), 1 = FAIL (regression or parity error).
"""
import argparse
import ctypes
import http.client
import json
import os
import platform
import re
import shutil
import signal
import statistics
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timezone

SECRET = "ci-perf-gate-secret-0123456789abcdef0123456789abcdef0123456789abcdef"
BENCH_TOKEN = "tp_bench_token_0123456789abcdef"

# ---------------------------------------------------------------------------
# Cross-platform process CPU + RSS sampling (Linux /proc and macOS rusage)
# ---------------------------------------------------------------------------
IS_DARWIN = platform.system() == "Darwin"

if IS_DARWIN:
    _lib = ctypes.CDLL("/usr/lib/libSystem.B.dylib")

    class _MachTimebase(ctypes.Structure):
        _fields_ = [("numer", ctypes.c_uint32), ("denom", ctypes.c_uint32)]

    class _RusageV4(ctypes.Structure):
        _fields_ = [
            ("ri_uuid", ctypes.c_uint8 * 16),
            ("ri_user_time", ctypes.c_uint64),
            ("ri_system_time", ctypes.c_uint64),
            ("ri_pkg_idle_wkups", ctypes.c_uint64),
            ("ri_interrupt_wkups", ctypes.c_uint64),
            ("ri_pageins", ctypes.c_uint64),
            ("ri_wired_size", ctypes.c_uint64),
            ("ri_resident_size", ctypes.c_uint64),
            ("ri_phys_footprint", ctypes.c_uint64),
            ("ri_proc_start_abstime", ctypes.c_uint64),
            ("ri_proc_exit_abstime", ctypes.c_uint64),
            ("ri_child_user_time", ctypes.c_uint64),
            ("ri_child_system_time", ctypes.c_uint64),
            ("ri_child_pkg_idle_wkups", ctypes.c_uint64),
            ("ri_child_interrupt_wkups", ctypes.c_uint64),
            ("ri_child_pageins", ctypes.c_uint64),
            ("ri_child_elapsed_abstime", ctypes.c_uint64),
            ("ri_diskio_bytesread", ctypes.c_uint64),
            ("ri_diskio_byteswritten", ctypes.c_uint64),
            ("ri_cpu_time_qos_default", ctypes.c_uint64),
            ("ri_cpu_time_qos_maintenance", ctypes.c_uint64),
            ("ri_cpu_time_qos_background", ctypes.c_uint64),
            ("ri_cpu_time_qos_utility", ctypes.c_uint64),
            ("ri_cpu_time_qos_legacy", ctypes.c_uint64),
            ("ri_cpu_time_qos_user_initiated", ctypes.c_uint64),
            ("ri_cpu_time_qos_user_interactive", ctypes.c_uint64),
            ("ri_billed_system_time", ctypes.c_uint64),
            ("ri_serviced_system_time", ctypes.c_uint64),
            ("ri_logical_writes", ctypes.c_uint64),
            ("ri_lifetime_max_phys_footprint", ctypes.c_uint64),
            ("ri_instructions", ctypes.c_uint64),
            ("ri_cycles", ctypes.c_uint64),
            ("ri_billed_energy", ctypes.c_uint64),
            ("ri_serviced_energy", ctypes.c_uint64),
            ("ri_interval_max_phys_footprint", ctypes.c_uint64),
            ("ri_runnable_time", ctypes.c_uint64),
            ("_pad", ctypes.c_uint64 * 16),
        ]

    _tb = _MachTimebase()
    _lib.mach_timebase_info(ctypes.byref(_tb))
    _NS_PER_TICK = _tb.numer / _tb.denom
else:
    _CLK_TCK = os.sysconf("SC_CLK_TCK")


def sample_proc(pid: int) -> dict:
    if IS_DARWIN:
        ru = _RusageV4()
        if _lib.proc_pid_rusage(pid, 4, ctypes.byref(ru)) != 0:
            raise OSError(f"proc_pid_rusage({pid}) failed")
        return {
            "cpu_s": ((ru.ri_user_time + ru.ri_system_time) * _NS_PER_TICK) / 1e9,
            "rss_mb": ru.ri_resident_size / 1048576.0,
            "peak_rss_mb": ru.ri_lifetime_max_phys_footprint / 1048576.0,
        }
    with open(f"/proc/{pid}/stat", "r") as f:
        stat_txt = f.read()
    # Field 2 is (comm) which may contain spaces/parens; split after last ')'
    after_comm = stat_txt.rsplit(")", 1)[1].split()
    # after_comm[0] is field 3 (state), so utime=field 14 => index 11, stime=field 15 => index 12
    utime = int(after_comm[11])
    stime = int(after_comm[12])
    rss_kb = 0
    hwm_kb = 0
    with open(f"/proc/{pid}/status", "r") as f:
        for line in f:
            if line.startswith("VmRSS:"):
                rss_kb = int(line.split()[1])
            elif line.startswith("VmHWM:"):
                hwm_kb = int(line.split()[1])
    return {
        "cpu_s": (utime + stime) / float(_CLK_TCK),
        "rss_mb": rss_kb / 1024.0,
        "peak_rss_mb": max(hwm_kb, rss_kb) / 1024.0,
    }


def ruby_dlext(ruby_bin: str) -> str:
    return subprocess.check_output(
        [ruby_bin, "-rrbconfig", "-e", 'print RbConfig::CONFIG["DLEXT"]'],
        text=True,
    ).strip()


def discover_ruby_files(app_dir: str) -> list[str]:
    files = []
    for sub in ("app", "lib"):
        base = os.path.join(app_dir, sub)
        if not os.path.isdir(base):
            continue
        for root, _, names in os.walk(base):
            for nm in names:
                if nm.endswith(".rb"):
                    files.append(os.path.join(root, nm))
    files.sort()
    return files


def detect_flags(rubun_bin: str) -> dict:
    help_txt = subprocess.run([rubun_bin, "--help"], capture_output=True, text=True).stdout
    return {
        "has_cache_dir": "--cache-dir" in help_txt,
        "rails_app_flag": "--rails-app-dir" if "--rails-app-dir" in help_txt else "--rails-app",
    }


def compile_aot_suite(rubun_bin: str, app_dir: str, out_path: str, cache_dir: str, env: dict, split_parts: int) -> dict:
    flags = detect_flags(rubun_bin)
    files = discover_ruby_files(app_dir)
    bundle_name = os.path.splitext(os.path.basename(out_path))[0]

    def run_compile(use_cache: bool) -> tuple[float, dict]:
        cmd = [
            rubun_bin, "compile",
            "--patch-bundle",
            flags["rails_app_flag"], app_dir,
            "--bundle-name", bundle_name,
            "--split-parts", str(split_parts),
            "-O", "3",
            "--target-cpu", "generic",
        ]
        if use_cache and flags["has_cache_dir"]:
            cmd += ["--cache-dir", cache_dir]
        cmd += [*files, "-o", out_path]
        t0 = time.monotonic()
        res = subprocess.run(cmd, env=env, capture_output=True, text=True)
        elapsed = time.monotonic() - t0
        if res.returncode != 0:
            raise RuntimeError(f"Compile failed ({rubun_bin}):\n{res.stdout[-2000:]}\n{res.stderr[-2000:]}")
        out = res.stdout + "\n" + res.stderr
        m_cov = re.search(r"AOT:\s+(\d+)\s+\(([0-9.]+)%\)", out)
        m_cache = re.search(r"cache:\s+hits=(\d+)/(\d+)", out)
        return elapsed, {
            "aot_methods": int(m_cov.group(1)) if m_cov else 0,
            "aot_pct": float(m_cov.group(2)) if m_cov else 0.0,
            "cache_hits": f"{m_cache.group(1)}/{m_cache.group(2)}" if m_cache else None,
        }

    # 1. Cold build (populates cache_dir when supported)
    shutil.rmtree(cache_dir, ignore_errors=True)
    os.makedirs(cache_dir, exist_ok=True)
    cold_s, meta = run_compile(use_cache=True)

    # 2. Warm full-hit rebuild
    warm_s = None
    incr_s = None
    if flags["has_cache_dir"]:
        warm_s, _ = run_compile(use_cache=True)

        # 3. 1-file incremental rebuild (touch app/models/column.rb safely and restore)
        col_file = os.path.join(app_dir, "app", "models", "column.rb")
        orig = open(col_file, "r").read()
        try:
            with open(col_file, "w") as f:
                f.write(orig + "\n# perf-gate incremental probe\n")
            incr_s, _ = run_compile(use_cache=True)
        finally:
            with open(col_file, "w") as f:
                f.write(orig)
        # Re-emit clean bundle matching unmodified source (fast cache hit)
        run_compile(use_cache=True)

    size_kb = os.path.getsize(out_path) / 1024.0
    return {
        "cold_s": round(cold_s, 3),
        "warm_s": round(warm_s, 3) if warm_s is not None else None,
        "incr_1file_s": round(incr_s, 3) if incr_s is not None else None,
        "size_kb": round(size_kb, 1),
        "aot_methods": meta["aot_methods"],
        "aot_pct": meta["aot_pct"],
        "has_cache_dir": flags["has_cache_dir"],
    }


def wait_ready(port: int, proc: subprocess.Popen, log_path: str, timeout: float = 45.0) -> float:
    t0 = time.monotonic()
    while time.monotonic() - t0 < timeout:
        if proc.poll() is not None:
            log = open(log_path).read() if os.path.exists(log_path) else ""
            raise RuntimeError(f"Server died during boot (rc={proc.returncode}):\n{log[-2500:]}")
        try:
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=2.0)
            conn.request("GET", "/up")
            resp = conn.getresponse()
            resp.read()
            conn.close()
            if resp.status == 200:
                return time.monotonic() - t0
        except OSError:
            pass
        time.sleep(0.03)
    log = open(log_path).read() if os.path.exists(log_path) else ""
    raise RuntimeError(f"Server on port {port} timed out:\n{log[-2500:]}")


def stop_server(proc: subprocess.Popen):
    if proc.poll() is None:
        proc.send_signal(signal.SIGTERM)
        try:
            proc.wait(timeout=5.0)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()


def normalize_body(path: str, body: bytes) -> bytes:
    if path.startswith("/api/") or path.startswith("/sites/") or path == "/up":
        return body
    s = body.decode("utf-8", errors="replace")
    s = re.sub(r'name="csrf-token" content="[^"]+"', 'name="csrf-token" content="X"', s)
    s = re.sub(r"Generated at [0-9T:\-+Z]+", "Generated at X", s)
    s = re.sub(r"Updated [^<]+ ago", "Updated X ago", s)
    return s.encode("utf-8")


def run_http_route(port: int, pid: int, sc: dict) -> dict:
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=15.0)
    method = sc["method"]
    path = sc["path"]
    headers = sc["headers"]
    body = sc.get("body")

    # Warmup (ensures YJIT compiles hot traces before measuring)
    for _ in range(sc["warmup"]):
        conn.request(method, path, body=body, headers=headers)
        r = conn.getresponse()
        r.read()
        if r.status != 200:
            raise RuntimeError(f"Warmup HTTP error on {method} {path}: status={r.status}")

    lat_ms = []
    sample_body = None
    before = sample_proc(pid)
    t0 = time.monotonic()
    deadline = t0 + sc["dur"]
    while True:
        rt0 = time.monotonic()
        conn.request(method, path, body=body, headers=headers)
        r = conn.getresponse()
        data = r.read()
        if r.status != 200:
            raise RuntimeError(f"HTTP error on {method} {path}: status={r.status} body={data[:200]!r}")
        if sample_body is None:
            sample_body = data
        lat_ms.append((time.monotonic() - rt0) * 1000.0)
        if time.monotonic() >= deadline and len(lat_ms) >= sc["min_reqs"]:
            break
    elapsed = time.monotonic() - t0
    after = sample_proc(pid)
    conn.close()

    lat_ms.sort()
    n = len(lat_ms)
    cpu_s = max(1e-6, after["cpu_s"] - before["cpu_s"])
    return {
        "requests": n,
        "rps": round(n / elapsed, 2),
        "p50_ms": round(lat_ms[n // 2], 3),
        "p95_ms": round(lat_ms[min(n - 1, int(n * 0.95))], 3),
        "cpu_ms_per_req": round((cpu_s * 1000.0) / n, 4),
        "bytes": len(sample_body) if sample_body else 0,
        "norm_bytes": len(normalize_body(path, sample_body or b"")),
    }


def make_scenarios() -> list[dict]:
    html_hdr = {"Host": "localhost", "Accept": "text/html"}
    json_hdr = {
        "Host": "localhost",
        "Accept": "application/json",
        "Content-Type": "application/json",
        "Authorization": f"Bearer {BENCH_TOKEN}",
    }
    patch_body = json.dumps({
        "item": {
            "title": "Synthetic Task #1: Optimize pipeline stage 1",
            "priority": "high",
            "tags": "backend, perf",
        }
    })
    return [
        {"name": "GET /up",                  "method": "GET",   "path": "/up",                        "headers": html_hdr, "warmup": 120, "dur": 1.8, "min_reqs": 250},
        {"name": "GET / (Dashboard ERB)",    "method": "GET",   "path": "/",                          "headers": html_hdr, "warmup": 65,  "dur": 2.2, "min_reqs": 40},
        {"name": "GET /boards/bench-board",  "method": "GET",   "path": "/boards/bench-board",        "headers": html_hdr, "warmup": 50,  "dur": 2.5, "min_reqs": 20},
        {"name": "GET /boards/.../items/1",  "method": "GET",   "path": "/boards/bench-board/items/1","headers": html_hdr, "warmup": 55,  "dur": 2.2, "min_reqs": 25},
        {"name": "GET /docs (Large ERB)",    "method": "GET",   "path": "/docs",                      "headers": html_hdr, "warmup": 50,  "dur": 2.2, "min_reqs": 25},
        {"name": "GET /api/v1/boards/bench", "method": "GET",   "path": "/api/v1/boards/bench-board", "headers": json_hdr, "warmup": 65,  "dur": 2.2, "min_reqs": 50},
        {"name": "GET /api/v1/items/1",      "method": "GET",   "path": "/api/v1/items/1",            "headers": json_hdr, "warmup": 70,  "dur": 2.2, "min_reqs": 60},
        {"name": "GET /sites/demo/docs",     "method": "GET",   "path": "/sites/demo/docs",           "headers": html_hdr, "warmup": 90,  "dur": 1.8, "min_reqs": 120},
        {"name": "PATCH /api/v1/items/1",    "method": "PATCH", "path": "/api/v1/items/1", "body": patch_body, "headers": json_hdr, "warmup": 65, "dur": 2.0, "min_reqs": 40, "write_io": True},
    ]


def run_http_once(app_dir: str, bundle_bin: str, db_bak: str, port: int, extra_env: dict, scenarios: list[dict], base_env: dict) -> dict:
    db_path = os.path.join(app_dir, "storage", "production.sqlite3")
    # On Linux CI runners, route production.sqlite3 through /dev/shm tmpfs when available
    # so SQLite WAL fsync latency does not inject disk I/O noise into CPU regression measurements.
    if not IS_DARWIN and os.path.isdir("/dev/shm") and os.access("/dev/shm", os.W_OK):
        shm_db = os.path.join("/dev/shm", f"rubun_pg_{os.getpid()}_{port}.sqlite3")
        shutil.copy2(db_bak, shm_db)
        for suf in ("-wal", "-shm"):
            p = shm_db + suf
            if os.path.exists(p):
                os.remove(p)
        if os.path.lexists(db_path):
            os.remove(db_path)
        os.symlink(shm_db, db_path)
    else:
        shm_db = None
        if os.path.islink(db_path):
            os.remove(db_path)
        shutil.copy2(db_bak, db_path)
        for suf in ("-wal", "-shm"):
            p = db_path + suf
            if os.path.exists(p):
                os.remove(p)

    env = {
        **base_env,
        "RAILS_ENV": "production",
        "RAILS_LOG_LEVEL": "warn",
        "SECRET_KEY_BASE": SECRET,
        "RUBYOPT": "--yjit",
        "PORT": str(port),
        "RAILS_MAX_THREADS": "1",
        "WEB_CONCURRENCY": "0",
        **extra_env,
    }
    log_fd, log_path = tempfile.mkstemp(prefix="rubun-pg-srv-", suffix=".log")
    os.close(log_fd)
    lf = open(log_path, "w")
    cmd = [bundle_bin, "exec", "puma", "-e", "production", "-b", f"tcp://127.0.0.1:{port}", "-t", "1:1", "-w", "0"]
    proc = subprocess.Popen(cmd, cwd=app_dir, env=env, stdout=lf, stderr=subprocess.STDOUT)
    try:
        boot_s = wait_ready(port, proc, log_path)
        routes_out = {}
        for sc in scenarios:
            routes_out[sc["name"]] = run_http_route(port, proc.pid, sc)
        mem = sample_proc(proc.pid)
        return {
            "boot_s": round(boot_s, 3),
            "rss_mb": round(mem["rss_mb"], 1),
            "peak_rss_mb": round(mem["peak_rss_mb"], 1),
            "routes": routes_out,
        }
    finally:
        stop_server(proc)
        lf.close()
        if os.path.exists(log_path):
            os.remove(log_path)
        if shm_db:
            if os.path.islink(db_path):
                os.remove(db_path)
            for suf in ("", "-wal", "-shm"):
                p = shm_db + suf
                if os.path.exists(p):
                    os.remove(p)


def run_tests_once(app_dir: str, bundle_bin: str, extra_env: dict, base_env: dict) -> dict:
    env = {
        **base_env,
        "RAILS_ENV": "test",
        "CI": "true",
        "RUBYOPT": "--disable-yjit",
        **extra_env,
    }
    t0 = time.monotonic()
    res = subprocess.run([bundle_bin, "exec", "rails", "test"], cwd=app_dir, env=env, capture_output=True, text=True)
    wall_s = time.monotonic() - t0
    if res.returncode != 0:
        raise RuntimeError(f"Minitest failed:\n{res.stdout[-2500:]}\n{res.stderr[-1000:]}")
    m_fin = re.search(r"Finished in ([0-9.]+)s, ([0-9.]+) runs/s", res.stdout)
    m_cnt = re.search(r"(\d+) runs, (\d+) assertions, (\d+) failures, (\d+) errors", res.stdout)
    if not m_cnt or int(m_cnt.group(3)) != 0 or int(m_cnt.group(4)) != 0:
        raise RuntimeError(f"Minitest had failures/errors:\n{res.stdout[-1500:]}")
    return {
        "wall_s": round(wall_s, 3),
        "minitest_s": round(float(m_fin.group(1)), 3) if m_fin else round(wall_s, 3),
        "runs": int(m_cnt.group(1)),
        "assertions": int(m_cnt.group(2)),
    }


def pct_delta(head_val: float, base_val: float) -> float:
    if base_val == 0:
        return 0.0
    return ((head_val - base_val) / base_val) * 100.0


def main():
    ap = argparse.ArgumentParser(description="Rubun PR Performance Regression Gate")
    ap.add_argument("--base-bin", required=True, help="Path to base rubun-rs binary")
    ap.add_argument("--head-bin", required=True, help="Path to head rubun-rs binary")
    ap.add_argument("--app-dir", required=True, help="Path to bench/ci_rails_app")
    ap.add_argument("--base-label", default="base", help="Display label for base (e.g. main@abc1234)")
    ap.add_argument("--head-label", default="head", help="Display label for head (e.g. pr@def5678)")
    ap.add_argument("--ruby-bin", default=shutil.which("ruby") or "ruby")
    ap.add_argument("--bundle-bin", default=shutil.which("bundle") or "bundle")
    ap.add_argument("--rounds", type=int, default=3, help="Interleaved HTTP A/B rounds")
    ap.add_argument("--test-rounds", type=int, default=3, help="Interleaved Minitest A/B rounds")
    ap.add_argument("--split-parts", type=int, default=8)
    ap.add_argument("--max-cpu-regression-pct", type=float, default=6.0, help="Fail route if paired median cpu_ms/req regresses > this pct (with wall/RPS confirming >4 pct)")
    ap.add_argument("--max-cpu-hard-pct", type=float, default=10.0, help="Fail route unconditionally if paired median cpu_ms/req regresses > this pct")
    ap.add_argument("--max-test-regression-pct", type=float, default=8.0)
    ap.add_argument("--max-boot-regression-pct", type=float, default=15.0)
    ap.add_argument("--max-rss-regression-pct", type=float, default=10.0)
    ap.add_argument("--max-cold-compile-pct", type=float, default=15.0)
    ap.add_argument("--max-warm-compile-pct", type=float, default=30.0)
    ap.add_argument("--report-md", default="")
    ap.add_argument("--report-json", default="")
    args = ap.parse_args()

    app_dir = os.path.abspath(args.app_dir)
    base_env = os.environ.copy()
    dlext = ruby_dlext(args.ruby_bin)

    tmp_dir = tempfile.mkdtemp(prefix="rubun-perf-gate-")
    try:
        # 1. Prepare and seed synthetic Rails 8.1 SQLite DBs
        print("=== [1/4] Preparing & seeding synthetic Rails 8.1 app ===", flush=True)
        prep_prod_env = {**base_env, "RAILS_ENV": "production", "SECRET_KEY_BASE": SECRET, "RUBUN_DISABLE": "1"}
        subprocess.run([args.bundle_bin, "exec", "rails", "db:prepare"], cwd=app_dir, env=prep_prod_env, check=True)
        subprocess.run([args.bundle_bin, "exec", "rails", "db:seed"], cwd=app_dir, env=prep_prod_env, check=True)
        prep_test_env = {**base_env, "RAILS_ENV": "test", "RUBUN_DISABLE": "1"}
        subprocess.run([args.bundle_bin, "exec", "rails", "db:test:prepare"], cwd=app_dir, env=prep_test_env, check=True)

        db_path = os.path.join(app_dir, "storage", "production.sqlite3")
        db_bak = os.path.join(tmp_dir, "production.sqlite3.bak")
        shutil.copy2(db_path, db_bak)

        # 2. Compile base & head AOT bundles
        print("=== [2/4] Compiling base & head AOT bundles (-O 3 + --cache-dir) ===", flush=True)
        base_bundle = os.path.join(tmp_dir, f"ci_app_base.{dlext}")
        head_bundle = os.path.join(tmp_dir, f"ci_app_head.{dlext}")
        compile_base = compile_aot_suite(args.base_bin, app_dir, base_bundle, os.path.join(tmp_dir, "cache-base"), base_env, args.split_parts)
        print(f"  base ({args.base_label}): cold={compile_base['cold_s']}s warm={compile_base['warm_s']}s incr={compile_base['incr_1file_s']}s size={compile_base['size_kb']}KB AOT={compile_base['aot_methods']} ({compile_base['aot_pct']}%)", flush=True)
        compile_head = compile_aot_suite(args.head_bin, app_dir, head_bundle, os.path.join(tmp_dir, "cache-head"), base_env, args.split_parts)
        print(f"  head ({args.head_label}): cold={compile_head['cold_s']}s warm={compile_head['warm_s']}s incr={compile_head['incr_1file_s']}s size={compile_head['size_kb']}KB AOT={compile_head['aot_methods']} ({compile_head['aot_pct']}%)", flush=True)

        # 3. Interleaved HTTP benchmark
        scenarios = make_scenarios()
        print(f"=== [3/4] Running HTTP A/B benchmark ({args.rounds} interleaved rounds, 9 routes, +YJIT) ===", flush=True)
        cruby_ref = run_http_once(app_dir, args.bundle_bin, db_bak, 4610, {"RUBUN_DISABLE": "1"}, scenarios, base_env)
        print(f"  CRuby +YJIT ref: boot={cruby_ref['boot_s']}s peak_rss={cruby_ref['peak_rss_mb']}MB", flush=True)

        base_http_runs = []
        head_http_runs = []
        base_extra = {"RUBUN_REQUIRED": "1", "RUBUN_AOT_PATH": base_bundle}
        head_extra = {"RUBUN_REQUIRED": "1", "RUBUN_AOT_PATH": head_bundle}

        for r in range(args.rounds):
            order = [("base", 4611, base_extra), ("head", 4612, head_extra)]
            if r % 2 == 1:
                order.reverse()
            round_out = {}
            for tag, port, extra in order:
                round_out[tag] = run_http_once(app_dir, args.bundle_bin, db_bak, port, extra, scenarios, base_env)
            base_http_runs.append(round_out["base"])
            head_http_runs.append(round_out["head"])
            print(
                f"  Round {r+1}/{args.rounds} ({order[0][0]}->{order[1][0]}): "
                f"base boot={round_out['base']['boot_s']}s rss={round_out['base']['peak_rss_mb']}MB | "
                f"head boot={round_out['head']['boot_s']}s rss={round_out['head']['peak_rss_mb']}MB",
                flush=True,
            )

        # 4. Interleaved Minitest suite benchmark
        print(f"=== [4/4] Running Minitest A/B benchmark ({args.test_rounds} interleaved rounds, no YJIT) ===", flush=True)
        cruby_test_ref = run_tests_once(app_dir, args.bundle_bin, {"RUBUN_DISABLE": "1"}, base_env)
        base_test_runs = []
        head_test_runs = []
        for r in range(args.test_rounds):
            order = [("base", base_extra), ("head", head_extra)]
            if r % 2 == 1:
                order.reverse()
            ro = {}
            for tag, extra in order:
                ro[tag] = run_tests_once(app_dir, args.bundle_bin, extra, base_env)
            base_test_runs.append(ro["base"])
            head_test_runs.append(ro["head"])
            print(
                f"  Test round {r+1}/{args.test_rounds}: "
                f"base={ro['base']['minitest_s']}s (wall {ro['base']['wall_s']}s) | "
                f"head={ro['head']['minitest_s']}s (wall {ro['head']['wall_s']}s)",
                flush=True,
            )

        # -------------------------------------------------------------------
        # Evaluate paired medians & regression gates
        # -------------------------------------------------------------------
        failures = []
        warnings = []
        route_summary = {}

        for sc in scenarios:
            nm = sc["name"]
            ref_nb = cruby_ref["routes"][nm]["norm_bytes"]
            b_nb = base_http_runs[0]["routes"][nm]["norm_bytes"]
            h_nb = head_http_runs[0]["routes"][nm]["norm_bytes"]
            parity_ok = (h_nb == b_nb) and (h_nb == ref_nb)
            if not parity_ok:
                failures.append(f"HTTP parity mismatch on `{nm}`: head={h_nb}B vs base={b_nb}B vs CRuby={ref_nb}B")

            b_cpu_med = statistics.median([x["routes"][nm]["cpu_ms_per_req"] for x in base_http_runs])
            h_cpu_med = statistics.median([x["routes"][nm]["cpu_ms_per_req"] for x in head_http_runs])
            b_rps_med = statistics.median([x["routes"][nm]["rps"] for x in base_http_runs])
            h_rps_med = statistics.median([x["routes"][nm]["rps"] for x in head_http_runs])
            b_p50_med = statistics.median([x["routes"][nm]["p50_ms"] for x in base_http_runs])
            h_p50_med = statistics.median([x["routes"][nm]["p50_ms"] for x in head_http_runs])

            # Paired ratios per round (more noise-resistant than ratio of medians)
            per_round_cpu = [
                pct_delta(head_http_runs[i]["routes"][nm]["cpu_ms_per_req"], base_http_runs[i]["routes"][nm]["cpu_ms_per_req"])
                for i in range(args.rounds)
            ]
            per_round_rps = [
                pct_delta(head_http_runs[i]["routes"][nm]["rps"], base_http_runs[i]["routes"][nm]["rps"])
                for i in range(args.rounds)
            ]
            paired_cpu_pct = statistics.median(per_round_cpu)
            paired_rps_pct = statistics.median(per_round_rps)

            # Write routes (SQLite fsync/WAL checkpoints) carry higher I/O variance than read routes
            cpu_lim = args.max_cpu_regression_pct * (1.8 if sc.get("write_io") else 1.0)
            cpu_hard = args.max_cpu_hard_pct * (1.8 if sc.get("write_io") else 1.0)
            maj = (args.rounds // 2) + 1
            bad_rounds = sum(
                1 for i in range(args.rounds)
                if per_round_cpu[i] > cpu_hard or (per_round_cpu[i] > cpu_lim and per_round_rps[i] < -4.0)
            )

            status = "PASS"
            if bad_rounds >= maj and (
                (paired_cpu_pct > cpu_hard) or (paired_cpu_pct > cpu_lim and paired_rps_pct < -4.0)
            ):
                status = "FAIL"
                failures.append(
                    f"Route `{nm}` regressed ({bad_rounds}/{args.rounds} rounds): cpu_ms/req {paired_cpu_pct:+.1f}% ({b_cpu_med:.3f} -> {h_cpu_med:.3f} ms), "
                    f"RPS {paired_rps_pct:+.1f}% ({b_rps_med:.1f} -> {h_rps_med:.1f})"
                )
            elif paired_cpu_pct > cpu_lim * 0.75:
                status = "WARN"
                warnings.append(f"Route `{nm}` slight slowdown: cpu_ms/req {paired_cpu_pct:+.1f}%, RPS {paired_rps_pct:+.1f}%")

            route_summary[nm] = {
                "cruby_rps": cruby_ref["routes"][nm]["rps"],
                "cruby_cpu_ms": cruby_ref["routes"][nm]["cpu_ms_per_req"],
                "base_rps": round(b_rps_med, 1),
                "head_rps": round(h_rps_med, 1),
                "paired_rps_pct": round(paired_rps_pct, 1),
                "base_cpu_ms": round(b_cpu_med, 3),
                "head_cpu_ms": round(h_cpu_med, 3),
                "paired_cpu_pct": round(paired_cpu_pct, 1),
                "base_p50_ms": round(b_p50_med, 2),
                "head_p50_ms": round(h_p50_med, 2),
                "parity_ok": parity_ok,
                "status": status,
            }

        # Boot, RSS, Minitest, Compile gates
        b_boot = statistics.median([x["boot_s"] for x in base_http_runs])
        h_boot = statistics.median([x["boot_s"] for x in head_http_runs])
        boot_pct = statistics.median([pct_delta(head_http_runs[i]["boot_s"], base_http_runs[i]["boot_s"]) for i in range(args.rounds)])
        if boot_pct > args.max_boot_regression_pct and (h_boot - b_boot) > 0.35:
            failures.append(f"Boot time regressed: {boot_pct:+.1f}% ({b_boot:.2f}s -> {h_boot:.2f}s)")

        b_rss = statistics.median([x["peak_rss_mb"] for x in base_http_runs])
        h_rss = statistics.median([x["peak_rss_mb"] for x in head_http_runs])
        rss_pct = statistics.median([pct_delta(head_http_runs[i]["peak_rss_mb"], base_http_runs[i]["peak_rss_mb"]) for i in range(args.rounds)])
        if rss_pct > args.max_rss_regression_pct and (h_rss - b_rss) > 15.0:
            failures.append(f"Peak RSS regressed: {rss_pct:+.1f}% ({b_rss:.1f} -> {h_rss:.1f} MB)")

        b_test = statistics.median([x["minitest_s"] for x in base_test_runs])
        h_test = statistics.median([x["minitest_s"] for x in head_test_runs])
        test_pct = statistics.median([pct_delta(head_test_runs[i]["minitest_s"], base_test_runs[i]["minitest_s"]) for i in range(args.test_rounds)])
        if test_pct > args.max_test_regression_pct and (h_test - b_test) > 0.15:
            failures.append(f"Minitest duration regressed: {test_pct:+.1f}% ({b_test:.2f}s -> {h_test:.2f}s)")

        cold_pct = pct_delta(compile_head["cold_s"], compile_base["cold_s"])
        if cold_pct > args.max_cold_compile_pct and (compile_head["cold_s"] - compile_base["cold_s"]) > 1.0:
            failures.append(f"Cold -O 3 compile regressed: {cold_pct:+.1f}% ({compile_base['cold_s']:.2f}s -> {compile_head['cold_s']:.2f}s)")

        warm_pct = None
        if compile_base["warm_s"] is not None and compile_head["warm_s"] is not None:
            warm_pct = pct_delta(compile_head["warm_s"], compile_base["warm_s"])
            if warm_pct > args.max_warm_compile_pct and (compile_head["warm_s"] - compile_base["warm_s"]) > 0.20:
                failures.append(f"Warm --cache-dir compile regressed: {warm_pct:+.1f}% ({compile_base['warm_s']:.2f}s -> {compile_head['warm_s']:.2f}s)")

        passed = len(failures) == 0

        # Build Markdown report
        verdict_badge = "✅ **PASS — Nenhuma regressão de performance detectada**" if passed else "❌ **FAIL — Regressão de performance ou paridade detectada**"
        lines = [
            "<!-- rubun-perf-gate -->",
            f"## Rubun PR Performance Gate — {verdict_badge}",
            "",
            f"- **Base:** `{args.base_label}` | **Head (PR):** `{args.head_label}`",
            f"- **Ambiente:** `{platform.system()} {platform.machine()}` · `Puma 1w/1t` · `RAILS_ENV=production` · `+YJIT` · `{args.rounds}` rodadas intercaladas A/B",
            "- **App:** `bench/ci_rails_app` (isolated synthetic Rails 8.1 + SQLite app)",
            "",
            "### 1. Rotas HTTP de produção (mediana pareada `head` vs `base`)",
            "",
            "| Rota | CRuby +YJIT (RPS) | Base RPS | PR RPS | Δ RPS | Base CPU/req | PR CPU/req | Δ CPU/req | Status |",
            "| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | :---: |",
        ]
        for sc in scenarios:
            nm = sc["name"]
            r = route_summary[nm]
            icon = "✅" if r["status"] == "PASS" else ("⚠️" if r["status"] == "WARN" else "❌")
            lines.append(
                f"| `{nm}` | {r['cruby_rps']:.1f} | {r['base_rps']:.1f} | **{r['head_rps']:.1f}** | {r['paired_rps_pct']:+.1f}% | "
                f"{r['base_cpu_ms']:.3f} ms | **{r['head_cpu_ms']:.3f} ms** | {r['paired_cpu_pct']:+.1f}% | {icon} |"
            )

        warm_b_str = f"{compile_base['warm_s']:.2f}s" if compile_base["warm_s"] is not None else "n/a"
        warm_h_str = f"{compile_head['warm_s']:.2f}s" if compile_head["warm_s"] is not None else "n/a"
        warm_d_str = f"{warm_pct:+.1f}%" if warm_pct is not None else "n/a"
        incr_b_str = f"{compile_base['incr_1file_s']:.2f}s" if compile_base["incr_1file_s"] is not None else "n/a"
        incr_h_str = f"{compile_head['incr_1file_s']:.2f}s" if compile_head["incr_1file_s"] is not None else "n/a"

        lines += [
            "",
            "### 2. Compilação, Boot, Memória e Testes (`Minitest` sem YJIT)",
            "",
            "| Métrica | CRuby ref | Base | PR (Head) | Δ (`PR` vs `Base`) | Limite |",
            "| :--- | ---: | ---: | ---: | ---: | ---: |",
            f"| **Build frio (`-O 3`)** | — | {compile_base['cold_s']:.2f}s | **{compile_head['cold_s']:.2f}s** | {cold_pct:+.1f}% | ≤ +{args.max_cold_compile_pct:.0f}% |",
            f"| **Build cache quente (`--cache-dir`)** | — | {warm_b_str} | **{warm_h_str}** | {warm_d_str} | ≤ +{args.max_warm_compile_pct:.0f}% |",
            f"| **Build incremental (1 arquivo)** | — | {incr_b_str} | **{incr_h_str}** | — | info |",
            f"| **Boot Puma (`+YJIT`)** | {cruby_ref['boot_s']:.2f}s | {b_boot:.2f}s | **{h_boot:.2f}s** | {boot_pct:+.1f}% | ≤ +{args.max_boot_regression_pct:.0f}% |",
            f"| **Peak RSS (`+YJIT`)** | {cruby_ref['peak_rss_mb']:.1f} MB | {b_rss:.1f} MB | **{h_rss:.1f} MB** | {rss_pct:+.1f}% | ≤ +{args.max_rss_regression_pct:.0f}% |",
            f"| **Minitest ({cruby_test_ref['runs']} runs, sem YJIT)** | {cruby_test_ref['minitest_s']:.2f}s | {b_test:.2f}s | **{h_test:.2f}s** | {test_pct:+.1f}% | ≤ +{args.max_test_regression_pct:.0f}% |",
            "",
            f"*Cobertura AOT no app sintético: base `{compile_base['aot_methods']}` ({compile_base['aot_pct']}%) · PR `{compile_head['aot_methods']}` ({compile_head['aot_pct']}%) · bundle `{compile_head['size_kb']:.0f} KB`.*",
        ]

        if failures:
            lines += ["", "### ❌ Falhas do Gate"]
            for fl in failures:
                lines.append(f"- {fl}")
        if warnings:
            lines += ["", "### ⚠️ Avisos (abaixo do limite de bloqueio)"]
            for w in warnings:
                lines.append(f"- {w}")

        md_text = "\n".join(lines) + "\n"
        print("\n" + md_text, flush=True)

        if args.report_md:
            with open(args.report_md, "w") as f:
                f.write(md_text)
        if args.report_json:
            payload = {
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "passed": passed,
                "failures": failures,
                "warnings": warnings,
                "base_label": args.base_label,
                "head_label": args.head_label,
                "compile": {"base": compile_base, "head": compile_head, "cold_pct": round(cold_pct, 1), "warm_pct": round(warm_pct, 1) if warm_pct is not None else None},
                "routes": route_summary,
                "boot": {"cruby_s": cruby_ref["boot_s"], "base_s": round(b_boot, 3), "head_s": round(h_boot, 3), "pct": round(boot_pct, 1)},
                "peak_rss_mb": {"cruby": cruby_ref["peak_rss_mb"], "base": round(b_rss, 1), "head": round(h_rss, 1), "pct": round(rss_pct, 1)},
                "minitest": {"cruby_s": cruby_test_ref["minitest_s"], "base_s": round(b_test, 3), "head_s": round(h_test, 3), "pct": round(test_pct, 1)},
            }
            with open(args.report_json, "w") as f:
                json.dump(payload, f, indent=2)

        sys.exit(0 if passed else 1)
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)
        # Keep bench/ci_rails_app/storage clean after run
        for fn in ("production.sqlite3", "production.sqlite3-wal", "production.sqlite3-shm", "test.sqlite3", "test.sqlite3-wal", "test.sqlite3-shm"):
            p = os.path.join(app_dir, "storage", fn)
            if os.path.exists(p):
                os.remove(p)
        shutil.rmtree(os.path.join(app_dir, "storage", "sites"), ignore_errors=True)


if __name__ == "__main__":
    main()
