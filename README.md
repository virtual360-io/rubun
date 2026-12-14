# rubun

> **⚠️ EXPERIMENTAL / DO NOT USE IN PRODUCTION**
>
> **Full transparency:** I know **NOTHING** about compilers. This project is **100% vibecoded** with AI coding agents and has **only been tested in internal/experimental environments**.
>
> **Do not run `rubun` in production.** Feel free to read the code, run the benchmarks, inspect the generated Rust, learn from it, or break it — just don't bet production traffic on it.

**Website (English + 🇧🇷 PT-BR):** https://virtual360-io.github.io/rubun/

`rubun` is a Bun-inspired Ahead-of-Time (AOT) Ruby & Rails ERB compiler built with a **Rust + portable C ABI shim** architecture on top of CRuby 4.0 + YJIT.

Unlike closed-world Ruby AOT compilers (such as Spinel) that drop the VM and reject `eval`, `rubun` keeps **CRuby (`libruby`) + YJIT** alive for full Ruby/Rails compatibility (`eval`, `define_method`, monkey-patching, C-extension gems) while compiling eligible Ruby methods, bundled gems, and whole Rails ERB views AOT to native Rust/LLVM machine code (`-O 3`) and accelerating hot Rails runtime paths with SIMD (ARM64 NEON / x86_64 SSE2).

---

## Architecture

- [`rust/crates/rubun-compiler`](rust/crates/rubun-compiler) — Pure-Rust compiler (`rubun-rs`): parses Ruby & ERB via `ruby-prism`, performs semantic analysis and whole-file ERB compilation, splits code into content-addressed `.rlib` parts (`--cache-dir`), and links native binaries or `.so`/`.bundle` extensions.
- [`rust/crates/rubun-rt`](rust/crates/rubun-rt) — Rust runtime + portable C `<ruby.h>` ABI probe & shim (`csrc/rubun_abi_probe.c`, `csrc/rubun_ruby_shim.c`):
  - Auto-probes target CRuby struct offsets & constants at build time (`macOS`/`Linux`, `ARM64`/`x86_64`, Ruby 3.4 / 4.0+) with startup ABI self-checks.
  - Native CFUNC watchpoints (`ModuleWatchpoint`, `SingletonWatchpoint`, `RequireWatchpoint`) for automatic deoptimization when code monkey-patches methods at runtime.
  - YJIT-aware dual-mode patching (`rubun_yjit_dual`) so YJIT continues inlining hot YARV loops while AOT ERB templates and native runtime paths execute at machine-code speed.
  - Portable SIMD + OS-native Rails accelerators:
    - Whole-file AOT ERB rendering + NEON/SSE2 HTML escaping & `SafeBuffer` fast paths
    - Single-pass NEON/SSE2 `ActiveSupport::JSON` encoder
    - Compiled `Journey` router trie, `FileUpdateChecker` (`kqueue`/`inotify`), `ActionDispatch::FileHandler`, `ParameterFilter`, `HostAuthorization`, `RequestId`, `Rack::ETag`, `RemoteIp`, `CookieStore`, `ActiveRecord` / `SQLite3` / `PostgreSQL` fast paths, and `ActiveSupport::Cache::FileStore`
- [`gem/`](gem) — Drop-in Rails gem (`Rubun::Railtie`, `Rubun::Builder`, `rubun analyze`, safe defaults: tests-only by default, `server = false`, `RUBUN_DISABLE=1` kill switch).
- [`bench/ci_rails_app`](bench/ci_rails_app) — Self-contained synthetic Rails 8.1 + SQLite app used for paired A/B CI benchmarks.
- [`test/`](test) — Automated compiler, runtime, SIMD, Rails, and gem regression suites.

---

## Benchmarks

### 1. Real-World Internal Rails 8.1 App (`aboard`, 36 routes — Official GCP `n2-standard-8`)

Measured on **`aboard`** (an internal Rails 8.1 application — 1,330 Ruby files, 577 ERB views, 6.6 GB SQLite database) in an isolated GCP **`n2-standard-8`** environment (`x86_64` Linux, **3 Puma workers × 3 threads**, `RAILS_ENV=production`) comparing stock **CRuby 4.0.10 `+YJIT`** vs **`rubun v0.4.2 +YJIT`** across **3 Latin-square cycles + 2 deterministic fixed-queue cycles** (**0 errors**, **36/36 HTTP 200 payload parity OK**):

#### Multi-Worker Throughput (3 Puma workers × 3 threads, deterministic fixed-queue)

| Mix / Concurrency | CRuby 4.0.10 `+YJIT` | `rubun v0.4.2 +YJIT` | Throughput Δ | CPU / req Δ |
| :--- | ---: | ---: | ---: | ---: |
| **HTML Mix (`c=6`)** | 7.55 RPS | **9.26 RPS** | **+22.7% RPS** | `394.4ms → 315.8ms` (**-19.9%**) · p95 `3,143ms → 2,521ms` (**-19.8%**) |
| **Production Mix (`c=12`)** | 10.11 RPS | **11.58 RPS** | **+14.6% RPS** | `291.2ms → 251.3ms` (**-13.7%**) |
| **Production Mix (`c=6`)** | 10.03 RPS | **11.48 RPS** | **+14.4% RPS** | `293.1ms → 255.5ms` (**-12.8%**) |

*(In the 3-cycle steady-state HTML mix at `c=6`, throughput reached `7.39` → **`9.53 RPS`**, **`+29.0%`** RPS.)*

#### 36-Route Latency & Non-DB Ruby/Views Breakdown (3-cycle median)

- **Production-weighted p50 latency:** **`-20.4%`** (CPU **`-19.5%`**) · **35/36 routes faster** (Healthcheck neutral at `1.5ms`)
- **ERB Views rendering (`views_ms`, 20 HTML routes):** **`-30.2%` median** (up to **`-56.5%`** best route)
- **Non-DB Ruby/Rails execution time (`total − SQLite`):** **`-28.3%` median** across all 36 routes

| Category | Routes | End-to-End p50 Δ | Non-DB Ruby/Views Δ | Best Route p50 Δ | Median SQLite % |
| :--- | ---: | ---: | ---: | ---: | ---: |
| **HTML / ERB Views** | 20 | **-16.6%** | **-27.1%** *(Views: **-30.2%**)* | **-29.5%** *(CPU -33.5%)* | 51.2% |
| **Internal Polling / API** | 4 | **-24.3%** | **-37.2%** | **-30.6%** *(CPU -30.9%)* | 18.4% |
| **JSON-RPC Endpoints** | 7 | **-19.6%** | **-30.2%** | **-28.1%** | 30.9% |
| **REST JSON API** | 4 | **-17.6%** | **-29.8%** | **-28.4%** | 27.8% |
| **Healthcheck** | 1 | **+1.6%** *(1.5ms)* | **0.0%** | **+1.6%** | 0.0% |
| **All Routes (Median)** | **36** | **-17.3%** *(Weighted: **-20.4%**)* | **-28.3%** | **-30.6%** | — |

> **Amdahl's Law note:** On the 6.6 GB SQLite database, ~51% of median HTML request time is spent inside `libsqlite3` queries, which is why cutting non-DB Ruby/Views by **-28% to -37%** (and ERB Views by **-30.2%** median, up to **-56.5%**) yields **-17.3%** median end-to-end latency (**-20.4%** weighted) and **+14.4% to +22.7% RPS** under multi-worker concurrency.

#### Build, Warmup, Boot & Memory (6.6 GB DB, 3 workers)

- **AOT bundle (`v0.4.2`):** `1,330` Ruby files (`962` app + `368` across 6 bundled gems) + `577` ERB views → `5,148` AOT methods (`44.2%`) in `47.7s` cold (8 cores).
- **Warmup (108 reqs across 36 routes):** `19.36s` → **`16.52s` (`-14.7%`)**
- **Boot (3-worker Puma cluster):** `5.86s` → `6.36s` (`+0.50s` for loading the 34 MB AOT `.so` across preload)
- **Steady-state cluster RSS (3 workers, fixed-queue `q_prod c=6`):** `2,107 MiB` → `2,289 MiB` (`+182 MiB` / `+8.6%` across 3 workers)

### 2. Reproducible Synthetic Rails 8.1 App (`bench/ci_rails_app`, 9 routes)

Measured on Linux `x86_64` with **CRuby 4.0.10 `+YJIT`**, **Rails 8.1 + SQLite**, Puma `1 worker / 1 thread`, `RAILS_ENV=production`, median of 3 interleaved paired A/B rounds using the self-contained app included in [`bench/ci_rails_app`](bench/ci_rails_app) and [`bench/ci_perf_gate.py`](bench/ci_perf_gate.py):

| Route | CRuby 4.0.10 `+YJIT` | `rubun +YJIT` | Speedup |
| :--- | ---: | ---: | ---: |
| `GET /` (Dashboard ERB) | 403.8 req/s | **601.2 req/s** | **+48.9% (1.49×)** |
| `GET /boards/:slug` (Kanban HTML ERB) | 196.9 req/s | **287.2 req/s** | **+45.9% (1.46×)** |
| `GET /docs` (Large ERB) | 397.2 req/s | **574.0 req/s** | **+44.5% (1.45×)** |
| `GET /up` (Healthcheck) | 2,855.4 req/s | **3,424.7 req/s** | **+19.9% (1.20×)** |
| `PATCH /api/v1/items/1` (Write JSON) | 1,208.9 req/s | **1,413.6 req/s** | **+16.9% (1.17×)** |
| `GET /sites/demo/docs` (Docs route) | 1,941.6 req/s | **2,260.6 req/s** | **+16.4% (1.16×)** |
| `GET /api/v1/items/1` (Read JSON) | 944.0 req/s | **1,073.4 req/s** | **+13.7% (1.14×)** |
| `GET /boards/.../items/1` (Markdown ERB) | 200.7 req/s | **220.4 req/s** | **+9.8% (1.10×)** |
| `GET /api/v1/boards/bench` (Board JSON) | 390.2 req/s | **419.3 req/s** | **+7.5% (1.07×)** |

**Build, tests & tradeoffs (same synthetic app):**
- Cold `-O 3` build: **0.68s** · 1-file incremental rebuild (`--cache-dir`): **0.03s**
- Minitest suite (`YJIT=off`): `0.91s` → **0.78s** (`-14.3%`)
- Peak RSS (`+YJIT`): `187.1 MB` → `214.8 MB` (`+27.7 MB` native runtime/code overhead)

---

## Building from Source

Requires Rust (`cargo` / `rustc`), a C compiler (`cc`), and CRuby 4.0:

```bash
cd rust
cargo build --release
```

Binary output: `rust/target/release/rubun-rs`

### Standalone CLI Usage

```bash
# Compile a standalone native executable
./rust/target/release/rubun-rs compile app.rb -o ./app

# Disallow string eval (Bun-style --disallow-code-generation-from-strings)
./rust/target/release/rubun-rs compile --disallow-code-generation-from-strings app.rb -o ./app

# Portable cross-CPU build (e.g. Docker)
./rust/target/release/rubun-rs compile --target-cpu generic app.rb -o ./app

# Build a Rails AOT patch bundle with incremental .rlib cache
./rust/target/release/rubun-rs compile --patch-bundle \
  --rails-app /path/to/rails_app --root /path/to/rails_app \
  --cache-dir /path/to/rails_app/tmp/rubun_cache \
  --split-parts 8 -O 3 app/**/*.rb -o /path/to/rails_app/rubun/app_aot.so
```

### Rails Gem Usage (Experiments Only!)

See [`gem/README.md`](gem/README.md) for full configuration options.

```ruby
# Gemfile
gem "rubun", git: "https://github.com/virtual360-io/rubun.git"
```

```bash
bundle install
bin/rails generate rubun:install   # optional initializer (server = false by default)
bundle exec rubun analyze          # inspect eligible project gems
bundle exec rubun build            # build AOT bundle (-O 3 + --cache-dir)
bundle exec rubun test             # run test suite
RUBUN_DISABLE=1 bin/rails server   # instant kill switch back to pure CRuby
```

---

## Running Tests

```bash
./test/run_all.sh
```

Includes:
1. `cargo test` — Rust compiler & ERB unit tests
2. `test/run_tests.rb --rs` — Core AOT compiler & runtime regression suite
3. `test/run_rails_rt_tests.rb` — Rails runtime & SIMD regression suite (`YJIT=off` & `YJIT=on`)
4. `test/run_rails_accel_tests.rb` — Rails HTTP/Middleware/ActiveRecord accelerators
5. `test/run_wave3_accel_tests.rb` — Extended Rails & PostgreSQL/Multi-DB/ERB accelerators
6. `test/run_gem_tests.rb` — Rails gem, Railtie, generator, and CLI tests

---

## Security & License

- **Security:** See [`SECURITY.md`](SECURITY.md). Remember: **do not use in production.**
- **License:** MIT — see [`LICENSE`](LICENSE).
