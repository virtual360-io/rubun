# rubun (Rails Gem)

> **⚠️ Experimental — Do Not Use in Production**
>
> `rubun` is a 100% vibecoded AOT Ruby & Rails ERB compiler experiment created with zero prior compiler engineering background and tested only in internal/experimental environments. **Do not deploy it to production.**

Drop-in Rails integration for the **rubun** AOT compiler (Rust + C ABI shim on CRuby 4.0).

## Installation

Add to your `Gemfile`:

```ruby
gem "rubun", git: "https://github.com/virtual360-io/rubun.git"
```

Then run:

```bash
bundle install
bin/rails generate rubun:install   # optional — creates config/initializers/rubun.rb and updates .gitignore
bundle exec rake rubun:build       # compiles .rb files, eligible gems, and ERB views (-O 3 + incremental cache)
bundle exec rubun test             # runs the test suite respecting config.yjit_in_tests
```

## Configuration

Even without an initializer, `Rubun::Railtie` applies conservative defaults:

- **`config.tests = true`** — activates rubun AOT in `Rails.env.test?`, automatically skipping setup rake tasks (`db:*`, `assets:*`, `rubun:*`).
- **`config.server = false`** — **disabled on server processes by default** (`development` / `production` / Puma).
- **`config.yjit_in_tests = false`** — **YJIT disabled in tests by default** (disables `config.yjit` before Rails' finisher and exports `RUBY_YJIT_ENABLE=0`).

To customize, edit `config/initializers/rubun.rb` (or `config.rubun.*` in `config/application.rb`):

```ruby
Rubun.configure do |config|
  config.tests = true          # default: true
  config.server = false        # default: false (opt-in only for experiments)
  config.yjit_in_tests = false # default: false (set true to keep YJIT on in tests)
end
```

### Environment Variable Overrides

- `RUBUN_DISABLE=1` — instant kill switch; disables rubun completely.
- `RUBUN_REQUIRED=1` — fail boot if the AOT library is missing or patches 0 methods (recommended in CI).
- `RUBUN_SERVER=1|0` — overrides `config.server`.
- `RUBUN_YJIT_IN_TESTS=1|0` — overrides `config.yjit_in_tests`.
- `RUBUN_VERBOSE=1` — prints activation diagnostics to stderr.

## Commands

| Command | Description |
| :--- | :--- |
| `bundle exec rubun install` / `rake rubun:install` | Downloads the prebuilt Linux/amd64 `rubun-rs` toolchain (with SHA-256 verification) or builds locally via Cargo |
| `bundle exec rubun build` / `rake rubun:build` | Compiles `.rb` files, eligible gems, and ERB views into `rubun/<app>_aot.{so,bundle}` with `-O 3` and `--cache-dir` |
| `bundle exec rubun analyze` | Prints JSON eligibility & size estimates for every bundled gem |
| `bundle exec rubun test [--yjit\|--no-yjit]` | Runs `bin/rails test` with `RUBY_YJIT_ENABLE` synced to `config.yjit_in_tests` |
| `bundle exec rubun status` / `rake rubun:status` | Prints configuration, toolchain path, and compiled bundle status |
| `bundle exec rubun clean` / `rake rubun:clean` | Removes compiled AOT binaries and incremental `.rlib` cache |

## Compiling Bundled Gems

`bundle exec rubun build` compiles the application and its eligible bundled gems by default (`:auto`). For an app-only build, pass `--no-compile-gems`, set `RUBUN_COMPILE_GEMS=0`, or set `config.compile_gems = false`.

- `--compile-gems` / `config.compile_gems = :all` compiles all eligible bundled gems.
- Passing an array of gem names restricts compilation to those gems; `config.exclude_gems` excludes specific gems. `rubun` always excludes itself.
- Each `(gem_name, version)` gets isolated `--cache-dir` `.rlib` parts so edits in `app/` never invalidate gem compilation caches.
- Methods needing Ruby frames, unprofitable native glue, or unsupported constructs transparently fall back to CRuby/YJIT.

With the synthetic Rails fixture bundle installed (`bench/ci_rails_app`), run `RUBUN_TEST_ALL_GEMS=1 ruby test/run_gem_tests.rb` to test cold builds, 1-file incremental edits, C fastpath precedence, and GC compaction parity in both YJIT modes.
