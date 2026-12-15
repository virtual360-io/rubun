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

Measured on **`aboard`** (an internal Rails 8.1 application — 962 Ruby files + 368 files across 6 bundled gems, 578 ERB views, 7.2 GB SQLite database) in an isolated GCP **`n2-standard-8`** environment (`x86_64` Linux, **3 Puma workers × 3 threads**, `RAILS_ENV=production`) comparing stock **CRuby 4.0.10 `+YJIT`** vs **`rubun v0.4.4 +YJIT`** across **3 Latin-square cycles + 2 deterministic fixed-queue cycles** (**0 errors**, **36/36 HTTP 200 payload parity OK**, **36/36 routes faster**):

#### Multi-Worker Throughput (3 Puma workers × 3 threads, deterministic fixed-queue)

| Mix / Concurrency | Throughput Speedup (vs CRuby `+YJIT`) | CPU / req Speedup | p95 Latency Speedup |
| :--- | ---: | ---: | ---: |
| **Production Mix (`c=6`)** | **`1.48×`** *(+47.9%)* | **`1.48×`** *(-32.3%)* | **`1.17×`** *(-14.5%)* |
| **Production Mix (`c=12`)** | **`1.47×`** *(+47.4%)* | **`1.45×`** *(-31.2%)* | **`1.26×`** *(-20.8%)* |
| **HTML Mix (`c=6`)** | **`1.39×`** *(+38.7%)* | **`1.34×`** *(-25.2%)* | **`1.31×`** *(-23.7%)* |

*(In the 3-cycle steady-state open-loop mixes, throughput reached **`1.40×`** on Prod Mix `c=6`, **`1.37×`** on HTML Mix `c=6`, and **`1.30×`** on Prod Mix `c=12` vs CRuby `+YJIT`.)*

#### 36-Route Latency & Non-DB Ruby/Views Breakdown (3-cycle median)

- **Production-weighted p50 speed:** **`1.48×`** *(-32.4%)* (weighted CPU **`1.48×`** / *-32.3%*) · **36/36 routes faster**
- **ERB Views rendering (`views_ms`, 20 HTML routes):** **`1.51×` median** *(-33.7%)* (up to **`2.00×`** / *-50.0%* best route)
- **Non-DB Ruby/Rails execution time (implied from 3-cycle p50 & SQLite share):** **`1.45×` median** *(-31.1%)* across all 36 routes (up to **`8.39×`** / *-88.1%* on Ruby-heavy API routes)

| Category | Routes | End-to-End p50 | Non-DB Ruby/Views | Best Route p50 | Median SQLite % |
| :--- | ---: | ---: | ---: | ---: | ---: |
| **REST JSON API** | 4 | **1.32×** | **1.60×** | **5.35×** *(CPU 5.09×)* | 28.0% |
| **Internal Polling / API** | 4 | **1.31×** | **1.41×** | **1.42×** *(CPU 1.44×)* | 17.5% |
| **JSON-RPC Endpoints** | 7 | **1.20×** | **1.38×** | **1.54×** *(CPU 1.50×)* | 32.4% |
| **HTML / ERB Views** | 20 | **1.18×** | **1.45×** *(Views: **1.51×**)* | **1.45×** *(CPU 1.56×)* | 50.5% |
| **Healthcheck** | 1 | **1.11×** *(1.0ms)* | **1.11×** | **1.11×** *(CPU 1.14×)* | 0.0% |
| **All Routes (Median)** | **36** | **1.20×** *(Weighted: **1.48×**)* | **1.45×** | **5.35×** | — |

> **Amdahl's Law note:** On the 7.2 GB SQLite database, ~50.5% of median HTML request time is spent inside `libsqlite3` queries, which is why speeding up non-DB Ruby/Views by **1.38× to 1.60×** (ERB Views **1.51×** median, up to **2.00×**, and Ruby-bound API endpoints up to **5.35×** end-to-end / **8.39×** non-DB) yields **1.48×** production-weighted speed (**36/36 faster**) and **1.39× to 1.48× multi-worker throughput**.

#### Build, Warmup, Boot & Memory (7.2 GB DB, 3 workers)

- **AOT bundle (`v0.4.4`):** `962` Ruby files + `368` Ruby files across 6 bundled gems + `578` ERB views → `5,141` AOT methods (`44.2%`), `34.2 MB` `.so` in `45.2s` cold (8 cores).
- **Warmup (108 reqs across 36 routes):** `18.03s` → **`13.48s` (`1.34×` faster)**
- **Boot (3-worker Puma cluster):** `5.33s` → `5.85s` (`+0.52s` loading `34.2 MB` `.so`)
- **Steady-state cluster RSS (3 workers, fixed-queue `q_prod c=6`):** `2,090 MiB` → `2,313 MiB` (`+223 MiB` / `+10.7%` across 3 workers)

### 2. Stacking `roundhouse --target ruby` + `rubun` vs Standalone `roundhouse` vs Stock Rails (10 routes — Official GCP `n2-standard-8`)

Measured on an internal Rails 8.1 + SQLite application (**69 Ruby files / ~7.6k LOC** across 19 controllers, 25 services, and 3 models; **12 ERB views / ~1.3k LOC**; **70 route declarations**; **133 Bundler gems**; **906 passing Minitest tests**) on an isolated GCP **`n2-standard-8`** (`Intel Xeon @ 2.80GHz`, Linux `x86_64`, Ruby `4.0.10 +YJIT +jemalloc`, Puma `1w/3t` pinned to CPUs `0–3`, `wrk -t4 -c32` pinned to CPUs `4–7`) across **3 rotated Latin-square cycles** (**0 errors**, **100% plain + gzip HTTP byte-for-byte parity**), comparing stock **Rails 8.1 + YJIT (`1.00×`)**, **Rails 8.1 + `rubun v0.4.4`** (`compile_gems = :auto`), standalone **`roundhouse --target ruby`**, and **`roundhouse --target ruby` + `rubun v0.4.4`**:

| Route Category | `Rails + rubun` vs `Rails` | `roundhouse (c=0)` vs `Rails` | **`roundhouse (c=0) + rubun`** vs `Rails` | **`combo / RH (c=0)`** | `roundhouse (c=1)` vs `Rails` | **`roundhouse (c=1) + rubun`** vs `Rails` | **`combo / RH (c=1)`** |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **Read-Only SQLite Query API** (`200`) | **1.82×** *(2.03× less CPU)* | 2.06× | **4.05×** | **1.97×** | 2.03× | **4.11×** | **2.02×** |
| **Landing HTML / ERB** (`200`) | **1.60×** | 4.43× | **5.55×** | **1.25×** | 4.40× | **5.57×** | **1.26×** |
| **Dynamic HTML View** (`200`) | **1.36×** | 3.23× | **4.54×** | **1.40×** | 3.26× | **4.62×** | **1.42×** |
| **JSON-RPC Endpoint** (`200`) | **1.44×** | 3.29× | **3.99×** | **1.21×** | 3.31× | **4.06×** | **1.23×** |
| **Static File Route A** (`200`) * | **1.28×** | 1.88× | **2.59×** | **1.38×** | 10.71× | **11.58×** | **1.08×** |
| **Static File Route B** (`200`) * | **1.29×** | 1.84× | **2.50×** | **1.36×** | 10.74× | **11.50×** | **1.07×** |
| **Healthcheck** (`200`) | **1.48×** | 2.97× | **3.17×** | **1.07×** | 2.93× | **3.10×** | **1.06×** |
| **Text / Script Endpoint** (`200`) | **1.19×** | 2.38× | **2.54×** | **1.07×** | 2.35× | **2.54×** | **1.08×** |
| **Route Miss A** (`404`) | **1.71×** | 2.93× | **3.08×** | **1.05×** | 2.90× | **2.96×** | **1.02×** |
| **Route Miss B** (`404`) | **1.64×** | 3.02× | **3.15×** | **1.04×** | 3.03× | **3.02×** | **1.00×** |
| **10-Route Geometric Mean** | **1.47× (10/10)** | **2.70×** | **3.40×** | **1.26× (10/10)** | **3.83×** | **4.58×** | **1.20× (9/10 + 1 tie)** |

*\* On the two static file routes, stock Rails returns `X-Sendfile` (`0 B` body) without a reverse proxy while `roundhouse` reads and serves the full HTML body. Boot & idle RSS (`1w/3t`): Rails `2.17s / 128.5 MB` → Rails + `rubun` `2.32s / 138.9 MB` (473 Ruby + 98 ERB incl. auto-gems, 9.3 MB `.so`); `roundhouse` `0.96s / 75.1 MB` → `roundhouse + rubun` `1.03s / 88.5 MB` (4,332 AOT methods, 12 MB `.so`).*

### 3. Reproducible Synthetic Rails 8.1 App (`bench/ci_rails_app`, 9 routes)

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
