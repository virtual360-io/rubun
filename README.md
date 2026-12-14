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

### 1. Real-World Internal Rails 8.1 App (`aboard`, 36 routes)

Measured on **`aboard`** (an internal Rails 8.1 application — ~950 Ruby files, ~570 ERB views, ~5 GB SQLite database) comparing **CRuby 4.0.10 `+YJIT`** vs **`rubun +YJIT`** in `RAILS_ENV=production` across 36 routes (**36/36 payload parity OK**):

| Category | Routes | Median Instructions Δ | Median CPU Time Δ | Best Route CPU Δ |
| :--- | ---: | ---: | ---: | ---: |
| **HTML / ERB Views** | 20 | **-40.1%** | **-35.4%** | **-55.2%** |
| **Healthcheck** | 1 | **-36.4%** | **-41.3%** | **-41.3%** |
| **Internal API / Polling** | 4 | **-29.0%** | **-28.2%** | **-36.7%** |
| **JSON-RPC Endpoints** | 7 | **-27.4%** | **-26.9%** | **-42.3%** |
| **REST JSON API** | 4 | **-26.6%** | **-20.1%** | **-24.5%** |
| **All Routes (Median)** | **36** | **-33.2%** | **-29.9%** | **-55.2%** |

- **Boot time (`+YJIT`):** `5.25s` → **`3.73s` (`-28.8%`)**
- **Peak RSS (`+YJIT`):** `439.7 MB` → **`397.5 MB` (`-42.2 MB` / `-9.6%`)**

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
