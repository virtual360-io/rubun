(() => {
  const ABOARD_CATEGORIES = [
    {
      id: "html_erb",
      routes: 20,
      cpuPct: 35.4,
      instrPct: 40.1,
      peakCpuPct: 55.2,
      name: {
        en: "HTML / ERB Views",
        "pt-BR": "Views HTML / ERB"
      }
    },
    {
      id: "healthcheck",
      routes: 1,
      cpuPct: 41.3,
      instrPct: 36.4,
      peakCpuPct: null,
      name: {
        en: "Healthcheck",
        "pt-BR": "Healthcheck"
      }
    },
    {
      id: "internal_polling",
      routes: 4,
      cpuPct: 28.2,
      instrPct: 29.0,
      peakCpuPct: 36.7,
      name: {
        en: "Internal API / Polling",
        "pt-BR": "API Interna / Polling"
      }
    },
    {
      id: "json_rpc",
      routes: 7,
      cpuPct: 26.9,
      instrPct: 27.4,
      peakCpuPct: 42.3,
      name: {
        en: "JSON-RPC Endpoints",
        "pt-BR": "Endpoints JSON-RPC"
      }
    },
    {
      id: "rest_json",
      routes: 4,
      cpuPct: 20.1,
      instrPct: 26.6,
      peakCpuPct: 24.5,
      name: {
        en: "REST JSON API",
        "pt-BR": "API REST JSON"
      }
    }
  ];

  const BENCHMARKS = [
    {
      id: "root",
      route: "GET /",
      category: "erb",
      cruby: 403.8,
      rubun: 601.2,
      pct: "+48.9%",
      mult: "1.49×",
      desc: {
        en: "Dashboard ERB",
        "pt-BR": "Dashboard ERB"
      }
    },
    {
      id: "kanban",
      route: "GET /boards/:slug",
      category: "erb",
      cruby: 196.9,
      rubun: 287.2,
      pct: "+45.9%",
      mult: "1.46×",
      desc: {
        en: "Kanban HTML ERB",
        "pt-BR": "Kanban HTML ERB"
      }
    },
    {
      id: "docs",
      route: "GET /docs",
      category: "erb",
      cruby: 397.2,
      rubun: 574.0,
      pct: "+44.5%",
      mult: "1.45×",
      desc: {
        en: "Large ERB",
        "pt-BR": "ERB grande"
      }
    },
    {
      id: "up",
      route: "GET /up",
      category: "api",
      cruby: 2855.4,
      rubun: 3424.7,
      pct: "+19.9%",
      mult: "1.20×",
      desc: {
        en: "Healthcheck",
        "pt-BR": "Healthcheck"
      }
    },
    {
      id: "patch_item",
      route: "PATCH /api/v1/items/1",
      category: "api",
      cruby: 1208.9,
      rubun: 1413.6,
      pct: "+16.9%",
      mult: "1.17×",
      desc: {
        en: "Write JSON",
        "pt-BR": "Escrita JSON"
      }
    },
    {
      id: "sites_docs",
      route: "GET /sites/demo/docs",
      category: "api",
      cruby: 1941.6,
      rubun: 2260.6,
      pct: "+16.4%",
      mult: "1.16×",
      desc: {
        en: "Docs route",
        "pt-BR": "Rota de docs"
      }
    },
    {
      id: "get_item",
      route: "GET /api/v1/items/1",
      category: "api",
      cruby: 944.0,
      rubun: 1073.4,
      pct: "+13.7%",
      mult: "1.14×",
      desc: {
        en: "Read JSON",
        "pt-BR": "Leitura JSON"
      }
    },
    {
      id: "markdown_erb",
      route: "GET /boards/.../items/1",
      category: "erb",
      cruby: 200.7,
      rubun: 220.4,
      pct: "+9.8%",
      mult: "1.10×",
      desc: {
        en: "Markdown ERB",
        "pt-BR": "ERB Markdown"
      }
    },
    {
      id: "board_json",
      route: "GET /api/v1/boards/bench",
      category: "api",
      cruby: 390.2,
      rubun: 419.3,
      pct: "+7.5%",
      mult: "1.07×",
      desc: {
        en: "Board JSON",
        "pt-BR": "Board JSON"
      }
    }
  ];

  const I18N = {
    en: {
      pageTitle: "rubun — Experimental AOT Ruby & Rails ERB Compiler in Rust",
      metaDesc:
        "A Bun-inspired Ahead-of-Time Ruby & Rails ERB compiler built in Rust + C ABI shim on top of CRuby 4.0 + YJIT. 100% vibecoded experiment — do not use in production.",

      // Top Warning Strip
      warnBadge: "Experiment Only · Do Not Use in Production",
      warnText:
        "I know <strong>NOTHING</strong> about compilers. <code>rubun</code> is <strong>100% vibecoded</strong> and tested only in internal/experimental environments.",
      warnLink: "Read the honest truth →",

      // Navbar
      brandBadge: "experimental",
      navArch: "Architecture",
      navFeatures: "Features",
      navBench: "Benchmarks",
      navCompare: "Compare",
      navStart: "Quickstart",
      navHonest: "Don't Use in Prod",
      navGitHub: "GitHub",

      // Hero
      heroEyebrow: "“We Can Fix Anything” · CRuby 4.0 + YJIT · Rust AOT Experiment",
      heroTitle:
        'Compile Ruby &amp; Rails ERB to <span class="gradient-text">native Rust</span>. Keep the VM.',
      heroSubtitle:
        "A Bun-inspired Ahead-of-Time (AOT) Ruby and Rails 8.1 compiler. Compiles eligible methods, bundled gems, and whole ERB templates to <code>-O 3</code> native machine code via <code>ruby-prism</code> — while CRuby + YJIT and native watchpoints handle <code>eval</code>, monkey-patching, and dynamic Ruby.",
      ctaQuickstart: "Quickstart &amp; CLI",
      ctaGitHub: "View on GitHub →",
      ctaHonest: "Read Why Not Prod",
      heroCallout:
        "<strong>Warning:</strong> Built by someone who knows <strong>NOTHING about compilers</strong>, 100% vibecoded with AI coding agents, and tested only in experimental labs. Clone, benchmark, read the generated Rust — <strong>never put production traffic on it.</strong>",

      // Hero Terminal
      termTitle: "rubun — incremental Rails AOT build",
      termCmd1: "bundle exec rubun build",
      termOut1:
        "▸ prism scan: 142 .rb + 38 .html.erb + 29 gems",
      termOut2:
        "✓ cold -O 3 build ready in 0.68s (rubun/app_aot.so)",
      termCmd2: "touch app/views/boards/show.html.erb && rubun build",
      termOut3:
        "▸ --cache-dir hit: 31/32 .rlib parts reused",
      termOut4:
        "✓ 1-file incremental rebuild finished in 0.03s",
      termCmd3: "RUBUN_DISABLE=1 bin/rails server",
      termOut5:
        "▸ instant kill switch active — running pure CRuby + YJIT",

      // Hero KPIs
      kpi1Val: "+48.9%",
      kpi1Label: "Dashboard ERB throughput",
      kpi1Sub: "601.2 vs 403.8 req/s (1.49× vs YJIT)",
      kpi2Val: "0.03s",
      kpi2Label: "1-file incremental rebuild",
      kpi2Sub: "Content-addressed .rlib --cache-dir",
      kpi3Val: "-14.3%",
      kpi3Label: "Minitest suite runtime",
      kpi3Sub: "0.91s → 0.78s (YJIT=off)",
      kpi4Val: "0%",
      kpi4Label: "Production readiness",
      kpi4Sub: "100% vibecoded · Do not use in prod",

      // We Can Fix Anything Manifesto
      manifestoKicker: "DHH's Thesis · Taken Literally",
      manifestoPill: "Inspired by DHH · Ruby on Rails",
      manifestoQuote:
        '“We Can Fix Anything.” <span class="gradient-text">So we can fix Rails performance too.</span>',
      manifestoBody:
        "DHH keeps reminding us that <strong>“We Can Fix Anything”</strong> — we don't have to give up Ruby's joy or rewrite our Rails apps in another language just to get native speed. <code>rubun</code> takes that literally: keep Rails, keep CRuby + YJIT, and fix the performance bottlenecks by compiling hot Ruby methods and whole ERB views straight to native Rust machine code.",

      // Architecture
      archKicker: "Why Not Drop the VM?",
      archTitle: "Hybrid AOT + CRuby + YJIT. Zero closed-world compromises.",
      archLead:
        "Closed-world Ruby AOT compilers (like Spinel) strip the VM and reject <code>eval</code>, dynamic <code>define_method</code>, and C-extension gems. <code>rubun</code> takes the opposite bet: patch native Rust machine code straight onto CRuby 4.0 + YJIT, and deoptimize instantly whenever Ruby gets dynamic.",
      archModeLabel: "Interactive execution path:",
      archBtnNormal: "Normal AOT Path (Native)",
      archBtnDeopt: "Monkey-Patch Detected (Deopt!)",

      pipe1Step: "01 · Source",
      pipe1Title: "Ruby, ERB & Gems",
      pipe1Desc:
        "Reads app <code>.rb</code> files, <code>.html.erb</code> / <code>.turbo_stream.erb</code> views, and Bundler gems (or skips unsupported/unprofitable ones automatically).",
      pipe2Step: "02 · Front-End",
      pipe2Title: "ruby-prism AST + Sema",
      pipe2Desc:
        "Parses via <code>ruby-prism</code>, fuses static HTML tags across whole ERB files, and tags dynamic frames or <code>eval</code> sites for transparent CRuby fallback.",
      pipe3Step: "03 · Native Codegen",
      pipe3Title: "Split Rust + SIMD (-O 3)",
      pipe3Desc:
        "Emits content-hashed <code>.rlib</code> crates with NEON/SSE2 HTML &amp; JSON kernels plus a build-time C <code>&lt;ruby.h&gt;</code> ABI struct-offset probe.",
      pipe4Step: "04 · Runtime",
      pipe4Title: "CRuby 4.0 + YJIT + Watchpoints",
      pipe4Desc:
        "Runs dual-mode patched methods alongside YJIT, guarded by <code>ModuleWatchpoint</code>, <code>SingletonWatchpoint</code>, and <code>RequireWatchpoint</code>.",

      archStatusNormalBadge: "NATIVE FAST PATH",
      archStatusNormalText:
        "Eligible methods &amp; whole ERB templates run in <code>-O 3</code> Rust machine code with SIMD NEON/SSE2 buffers while YJIT continues inlining hot YARV callers.",
      archStatusDeoptBadge: "WATCHPOINT TRIGGERED → YARV",
      archStatusDeoptText:
        "A gem or test reopened a class or called <code>define_method</code>. Native CFUNC watchpoints immediately invalidate affected inline caches and hand execution back to CRuby/YJIT.",

      // Features Bento
      featKicker: "Core Capabilities",
      featTitle: "Built like Bun. Wired directly into CRuby 4.0.",
      featLead:
        "Six focused native pieces engineered in Rust and a tiny portable C ABI shim — aimed straight at real Rails bottlenecks.",

      f1Title: "Whole-File AOT ERB Compiler",
      f1Desc:
        "Parses <code>.html.erb</code> and <code>.turbo_stream.erb</code> via <code>ruby-prism</code>, fusing static HTML chunks and ARM64 NEON / x86_64 SSE2 HTML escaping directly into native Rust output buffers.",
      f2Title: "YJIT-Aware Dual-Mode Patching",
      f2Desc:
        "Via <code>rubun_yjit_dual</code>, YJIT keeps compiling and inlining hot YARV loops while AOT ERB views, native kernels, and SIMD accelerators run at compiled machine-code speed.",
      f3Title: "Instant Monkey-Patch Watchpoints",
      f3Desc:
        "Native CFUNC watchpoints (<code>ModuleWatchpoint</code>, <code>SingletonWatchpoint</code>, <code>RequireWatchpoint</code>) automatically deoptimize affected caches if code reopens classes or patches methods at runtime.",
      f4Title: "SIMD & OS-Native Rails Accelerators",
      f4Desc:
        "Single-pass NEON/SSE2 <code>ActiveSupport::JSON</code> encoder, <code>kqueue</code>/<code>inotify</code> <code>FileUpdateChecker</code>, compiled <code>Journey</code> router trie, <code>ActiveRecord</code> / <code>SQLite3</code> / <code>PostgreSQL</code> fast paths, <code>SafeBuffer</code>, <code>Rack::ETag</code>, and <code>CookieStore</code>.",
      f5Title: "Content-Addressed .rlib Incremental Cache",
      f5Desc:
        "<code>--cache-dir</code> splits your application and bundled gems into content-hashed <code>.rlib</code> parts so changing 1 file rebuilds in <code>0.03s</code> with exact <code>-O 3</code> parity.",
      f6Title: "Drop-In Rails Gem & Inspector",
      f6Desc:
        "One <code>Gemfile</code> entry, safe defaults (<code>tests = true</code>, <code>server = false</code>, <code>yjit_in_tests = false</code>), <code>rubun analyze</code> gem eligibility JSON reports, and the instant <code>RUBUN_DISABLE=1</code> kill switch.",

      // Benchmarks
      benchKicker: "Verified Benchmarks",
      benchTitle: "Two benchmark datasets: real-world scale & reproducible CI.",
      benchLead:
        "Compare <code>rubun +YJIT</code> against baseline <code>CRuby 4.0.10 +YJIT</code> across two datasets: <strong><code>aboard</code></strong> (an internal Rails 8.1 application across 36 routes) and <strong><code>bench/ci_rails_app</code></strong> (the repo's reproducible synthetic Rails 8.1 + SQLite app).",
      dsAboardPill: "Internal App · 36 Routes",
      dsAboardState: "● Viewing",
      dsViewing: "● Viewing",
      dsInspect: "Click to inspect →",
      dsAboardSub: "An internal Rails 8.1 application",
      dsAboardScope: "~950 Ruby files · ~570 ERB views · ~5 GB SQLite DB · RAILS_ENV=production",
      dsAboardC1: "-29.9% median CPU",
      dsAboardC2: "-35.4% ERB CPU",
      dsAboardC3: "-28.8% boot",
      dsAboardC4: "-42.2 MB RSS",
      dsAboardC5: "36/36 parity OK",
      dsCiPill: "Reproducible CI App · 9 Routes",
      dsCiState: "Click to inspect →",
      dsCiSub: "Isolated synthetic Rails 8.1 + SQLite app",
      dsCiScope: "Linux x86_64 · Puma 1w/1t · RAILS_ENV=production · Median of 3 A/B rounds",
      dsCiC1: "+48.9% ERB req/s",
      dsCiC2: "0.03s rebuild",
      dsCiC3: "-14.3% Minitest",
      dsCiC4: "9/9 routes RPS",
      aboardTopDesc: "An internal Rails 8.1 application · 36 routes · CRuby 4.0.10 +YJIT vs rubun +YJIT",
      aboardLegendCpu: "Median CPU time reduction",
      aboardLegendInstr: "Median retired instructions reduction",
      abK1Kicker: "Median CPU (36 Routes)",
      abK1Val: "-29.9%",
      abK1Note: "-33.2% instructions · -29.1% CPU cycles",
      abK2Kicker: "Boot Time (+YJIT)",
      abK2Val: "5.25s → 3.73s",
      abK2Note: "-28.8% faster cold app boot",
      abK3Kicker: "Peak RSS (+YJIT)",
      abK3Val: "439.7 → 397.5 MB",
      abK3Note: "-42.2 MB (-9.6% lower peak memory)",
      abK4Kicker: "Payload Parity",
      abK4Val: "36 / 36 OK",
      abK4Note: "0 response diffs across all 36 routes",
      abRouteSingular: "route",
      abRoutePlural: "routes",
      abBarCpu: "CPU time",
      abBarInstr: "Instructions",
      abUpTo: "up to",
      abCpuSuffix: "CPU",
      aboardFootnote:
        "Dataset note: aboard is an internal Rails 8.1 application (~950 Ruby files, ~570 ERB views, ~5 GB SQLite DB) benchmarked in RAILS_ENV=production comparing CRuby 4.0.10 +YJIT vs rubun +YJIT across all 36 routes (36/36 payload parity OK, 0 diffs).",
      tabAll: "All 9 Routes",
      tabErb: "ERB Heavy (4)",
      tabApi: "JSON API & System (5)",
      legendBaseline: "CRuby 4.0.10 + YJIT",
      legendRubun: "rubun + YJIT (-O 3)",
      barLabelBaseline: "CRuby+YJIT",
      barLabelRubun: "rubun+YJIT",
      reqUnit: "req/s",
      deltaPrefix: "Gain:",

      t1Kicker: "Cold -O 3 Build",
      t1Val: "0.68s",
      t1Note: "Full synthetic app + gem crates",
      t2Kicker: "1-File Rebuild (--cache-dir)",
      t2Val: "0.03s",
      t2Note: "Content-addressed .rlib part reuse",
      t3Kicker: "Minitest Suite (YJIT=off)",
      t3Val: "0.91s → 0.78s",
      t3Note: "-14.3% faster test suite startup & run",
      t4Kicker: "Peak RSS (+YJIT Tradeoff)",
      t4Val: "187.1 → 214.8 MB",
      t4Note: "+27.7 MB native runtime & AOT code overhead",

      benchFootnote:
        "Synthetic benchmark caveat: isolated Rails 8.1 + SQLite workload (bench/ci_rails_app) is not representative of complex multi-service production traffic. Peak RSS increases by +27.7 MB due to embedded native Rust runtime & compiled AOT sections.",

      // Comparison Table
      compKicker: "Architectural Tradeoffs",
      compTitle: "How rubun compares to pure CRuby + YJIT and Closed-World AOT.",
      compLead:
        "Instead of throwing away CRuby's ecosystem to gain native compilation, rubun treats CRuby 4.0 + YJIT as the dynamic safety net.",

      thMetric: "Dimension",
      thCruby: "CRuby 4.0 + YJIT",
      thSpinel: "Closed-World AOT (Spinel)",
      thRubun: "rubun (Hybrid AOT + YJIT)",

      cRow1Label: "Execution Engine",
      cRow1Cruby: '<span class="cell-pill pill-muted">VM + JIT</span><br>YARV bytecode + YJIT lazy basic-block versioning',
      cRow1Spinel: '<span class="cell-pill pill-muted">Standalone</span><br>VM stripped; pure AOT binary',
      cRow1Rubun: '<span class="cell-pill pill-green">Hybrid Native + VM</span><br>Rust <code>-O 3</code> AOT + embedded CRuby 4.0 + YJIT',

      cRow2Label: "Dynamic Ruby (eval, define_method)",
      cRow2Cruby: '<span class="cell-pill pill-green">100% Supported</span><br>Native language semantics',
      cRow2Spinel: '<span class="cell-pill pill-red">Rejected</span><br>Disallowed by closed-world model',
      cRow2Rubun: '<span class="cell-pill pill-green">100% Supported</span><br>Transparent CRuby/YJIT fallback (optional Bun-style opt-out flag)',

      cRow3Label: "C-Extension Gems",
      cRow3Cruby: '<span class="cell-pill pill-green">Full Compatibility</span><br>Works out of the box',
      cRow3Spinel: '<span class="cell-pill pill-red">Limited / Broken</span><br>Requires custom shims or rewrites',
      cRow3Rubun: '<span class="cell-pill pill-green">Full Compatibility</span><br>Standard RubyGems + Bundler ABI',

      cRow4Label: "Whole-File ERB & SIMD",
      cRow4Cruby: '<span class="cell-pill pill-muted">Ruby / String Buffers</span><br>Dynamic template dispatch',
      cRow4Spinel: '<span class="cell-pill pill-muted">Limited</span><br>No Rails ERB runtime integration',
      cRow4Rubun: '<span class="cell-pill pill-green">Fused AOT + NEON/SSE2</span><br>Whole ERB buffers + single-pass JSON/HTML SIMD',

      cRow5Label: "Monkey-Patch Safety",
      cRow5Cruby: '<span class="cell-pill pill-green">Native</span><br>Method invalidation in YJIT',
      cRow5Spinel: '<span class="cell-pill pill-red">Unsupported</span><br>Closed class hierarchy at compile time',
      cRow5Rubun: '<span class="cell-pill pill-green">Watchpoint Deopt</span><br>Instant fallback via CFUNC watchpoints',

      cRow6Label: "Production Readiness",
      cRow6Cruby: '<span class="cell-pill pill-green">Battle-Tested</span><br>Powers production Rails worldwide',
      cRow6Spinel: '<span class="cell-pill pill-amber">Experimental</span><br>Research / constrained targets',
      cRow6Rubun: '<span class="cell-pill pill-red">DO NOT USE IN PROD</span><br>100% vibecoded lab experiment only',

      // Quickstart
      qsKicker: "Try It Locally (Lab / Test Only)",
      qsTitle: "One Gemfile line or a standalone CLI.",
      qsLead:
        "Inspect your gem eligibility, test an incremental build, or compile a standalone Ruby script to native Rust machine code.",
      qsTabGem: "Rails Gem",
      qsTabCli: "Standalone CLI",
      qsTabTest: "Run Tests",
      copyBtn: "Copy",
      copiedBtn: "Copied!",

      qsGemCaption:
        "Safe by default: active only in tests (<code>tests = true</code>, <code>server = false</code>, <code>yjit_in_tests = false</code>). Set <code>RUBUN_DISABLE=1</code> anytime as an instant kill switch.",
      qsCliCaption:
        "Build <code>rubun-rs</code> with Cargo, compile standalone Ruby scripts, or emit a cached Rails server binary. Use <code>--keep-rs</code> to inspect every line of generated Rust.",
      qsTestCaption:
        "<code>bundle exec rubun test</code> boots <code>bin/rails test</code> with deterministic YJIT control and compiled AOT paths — or bypass everything instantly with <code>RUBUN_DISABLE=1</code>.",

      qsGemC1: "# Gemfile",
      qsGemC2: "# 1. Inspect gem eligibility & fallback reasons as JSON",
      qsGemC3: "# 2. Compile app + eligible gems + ERB views (-O 3 + .rubun/cache)",
      qsGemC4: "# config/initializers/rubun.rb (safe defaults shown)",
      qsGemC5: "# active in Rails.env.test?",
      qsGemC6: "# opt-in only for Puma/server",
      qsGemC7: "# skip JIT warmup during test runs",

      qsCliC1: "# Build rubun-rs against CRuby 4.0 on your PATH",
      qsCliC2: "# Compile a standalone native Ruby executable",
      qsCliC3: "# Disallow runtime string eval (Bun-style) + portable Docker target",
      qsCliC4: "# Compile a Rails app + ERB views with incremental .rlib cache",

      qsTestC1: "# Run Minitest suite via rubun (respects config.yjit_in_tests)",
      qsTestC2: "# Override YJIT explicitly for an A/B run",
      qsTestC3: "# Check current toolchain, configuration, and compiled library",
      qsTestC4: "# Instant kill switch — bypass rubun completely without touching code",
      tagRebuild: "0.03s rebuild",
      tagHtmlFusion: "HTML Fusion",
      tagRlibCache: ".rlib cache",
      tagCShim: "C ABI shim",
      tagYjitInline: "YJIT Inlining",
      tagRlibParts: ".rlib parts",

      // Honest Truth
      honestBadge: "⚠ Brutally Honest Disclaimer",
      honestTitle: "Why This Exists — And Why You Should NOT Use It in Production",
      honestIntro:
        "Let's skip the hype and be 100% transparent before you even run <code>git clone</code>:",
      h1Title: "1. “I know NOTHING about compilers.”",
      h1Body:
        "Zero formal compiler background. No register-allocation wizardry, no LLVM IR course, no academic rigor. This started purely from curiosity: <em>what happens if you bring Bun-style native ergonomics to Ruby and Rails without deleting CRuby?</em>",
      h2Title: "2. 100% Vibecoded End-to-End",
      h2Body:
        "Every layer — the <code>ruby-prism</code> AST walker, Rust crate splitter, C <code>&lt;ruby.h&gt;</code> struct-offset probe, NEON/SSE2 escaping kernels, and CFUNC watchpoints — was built by steering AI coding agents.",
      h3Title: "3. Tested Only in Experimental Environments",
      h3Body:
        "Verified against an automated test suite and our isolated synthetic Rails 8.1 benchmark app (<code>bench/ci_rails_app</code>). It has never been battle-hardened under chaotic real-world production traffic, memory pressure, or adversarial inputs.",
      h4Title: "4. Seriously: DO NOT USE IN PRODUCTION",
      h4Body:
        "Clone it, benchmark it, pass <code>--keep-rs</code> to read the generated Rust, inspect the ABI shim, laugh at edge cases, and open weird PRs. Just please don't put your production users on it!",
      honestCta: "Clone &amp; Explore on GitHub →",
      honestMit: "MIT Licensed · Built for curiosity &amp; learning",

      // Footer
      footerTagline: "100% vibecoded · Experimental Ruby &amp; Rails AOT compiler · Not for production.",
      footerLicense: "MIT License",
      footerBackTop: "Back to top ↑"
    },

    "pt-BR": {
      pageTitle: "rubun — Compilador AOT Experimental de Ruby & Rails ERB em Rust",
      metaDesc:
        "Um compilador Ahead-of-Time inspirado no Bun para Ruby e Rails ERB em Rust + shim C sobre CRuby 4.0 + YJIT. Experimento 100% vibecodado — não use em produção.",

      // Top Warning Strip
      warnBadge: "Apenas Experimento · Não Use em Produção",
      warnText:
        "Eu não entendo <strong>NADA</strong> de compiladores. O <code>rubun</code> foi <strong>100% vibecodado</strong> e testado apenas em ambientes internos/experimentais.",
      warnLink: "Leia a verdade →",

      // Navbar
      brandBadge: "experimental",
      navArch: "Arquitetura",
      navFeatures: "Recursos",
      navBench: "Benchmarks",
      navCompare: "Comparação",
      navStart: "Início Rápido",
      navHonest: "Não Use em Prod",
      navGitHub: "GitHub",

      // Hero
      heroEyebrow: "“We Can Fix Anything” · CRuby 4.0 + YJIT · Experimento AOT em Rust",
      heroTitle:
        'Compile Ruby e Rails ERB para <span class="gradient-text">Rust nativo</span>. Mantenha a VM.',
      heroSubtitle:
        "Um compilador Ahead-of-Time (AOT) inspirado no Bun para Ruby e Rails 8.1. Compila métodos elegíveis, gems do Bundler e templates ERB inteiros para código de máquina <code>-O 3</code> via <code>ruby-prism</code> — enquanto CRuby + YJIT e watchpoints nativos cuidam de <code>eval</code>, monkey-patching e Ruby dinâmico.",
      ctaQuickstart: "Início Rápido &amp; CLI",
      ctaGitHub: "Ver no GitHub →",
      ctaHonest: "Por Que Não Usar em Prod",
      heroCallout:
        "<strong>Aviso:</strong> Feito por alguém que <strong>NÃO entende NADA de compiladores</strong>, 100% vibecodado com agentes de IA e testado apenas em laboratórios experimentais. Clone, rode benchmarks, leia o Rust gerado — <strong>jamais coloque tráfego de produção nisso.</strong>",

      // Hero Terminal
      termTitle: "rubun — build incremental AOT para Rails",
      termCmd1: "bundle exec rubun build",
      termOut1:
        "▸ prism scan: 142 .rb + 38 .html.erb + 29 gems",
      termOut2:
        "✓ build frio -O 3 pronto em 0.68s (rubun/app_aot.so)",
      termCmd2: "touch app/views/boards/show.html.erb && rubun build",
      termOut3:
        "▸ acerto em --cache-dir: 31/32 partes .rlib reaproveitadas",
      termOut4:
        "✓ rebuild incremental de 1 arquivo concluído em 0.03s",
      termCmd3: "RUBUN_DISABLE=1 bin/rails server",
      termOut5:
        "▸ kill switch instantâneo ativo — rodando CRuby + YJIT puro",

      // Hero KPIs
      kpi1Val: "+48.9%",
      kpi1Label: "Throughput em ERB (Dashboard)",
      kpi1Sub: "601.2 vs 403.8 req/s (1.49× vs YJIT)",
      kpi2Val: "0.03s",
      kpi2Label: "Rebuild incremental (1 arquivo)",
      kpi2Sub: "Cache por conteúdo em .rlib (--cache-dir)",
      kpi3Val: "-14.3%",
      kpi3Label: "Tempo da suíte Minitest",
      kpi3Sub: "0.91s → 0.78s (YJIT=off)",
      kpi4Val: "0%",
      kpi4Label: "Prontidão para produção",
      kpi4Sub: "100% vibecodado · Não use em prod",

      // We Can Fix Anything Manifesto
      manifestoKicker: "A Tese do DHH · Levada ao Pé da Letra",
      manifestoPill: "Inspirado no DHH · Ruby on Rails",
      manifestoQuote:
        '“We Can Fix Anything.” <span class="gradient-text">Então podemos corrigir a performance do Rails também.</span>',
      manifestoBody:
        "O DHH vive dizendo que <strong>“We Can Fix Anything”</strong> — não precisamos abrir mão da produtividade do Ruby nem reescrever nossas apps Rails em outra linguagem só para ter velocidade nativa. O <code>rubun</code> leva isso ao pé da letra: mantenha o Rails, mantenha o CRuby + YJIT e corrija os gargalos de performance compilando métodos Ruby quentes e views ERB inteiras direto para código de máquina nativo em Rust.",

      // Architecture
      archKicker: "Por Que Não Remover a VM?",
      archTitle: "AOT Híbrido + CRuby + YJIT. Sem abrir mão do Ruby dinâmico.",
      archLead:
        "Compiladores AOT de mundo fechado (como o Spinel) removem a VM e rejeitam <code>eval</code>, <code>define_method</code> dinâmico e gems com extensão em C. O <code>rubun</code> faz a aposta oposta: aplica patches de Rust nativo direto sobre o CRuby 4.0 + YJIT e faz deotimização instantânea sempre que o Ruby fica dinâmico.",
      archModeLabel: "Fluxo interativo de execução:",
      archBtnNormal: "Caminho AOT Normal (Nativo)",
      archBtnDeopt: "Monkey-Patch Detectado (Deopt!)",

      pipe1Step: "01 · Origem",
      pipe1Title: "Ruby, ERB & Gems",
      pipe1Desc:
        "Lê arquivos <code>.rb</code> da aplicação, views <code>.html.erb</code> / <code>.turbo_stream.erb</code> e gems do Bundler (pulando arquivos incompatíveis ou sem ganho).",
      pipe2Step: "02 · Front-End",
      pipe2Title: "AST ruby-prism + Sema",
      pipe2Desc:
        "Analisa via <code>ruby-prism</code>, funde tags HTML estáticas em arquivos ERB inteiros e marca frames dinâmicos ou <code>eval</code> para fallback transparente no CRuby.",
      pipe3Step: "03 · Codegen Nativo",
      pipe3Title: "Rust Dividido + SIMD (-O 3)",
      pipe3Desc:
        "Gera crates <code>.rlib</code> com hash de conteúdo, kernels HTML/JSON em NEON/SSE2 e probe C em tempo de build para offsets da ABI <code>&lt;ruby.h&gt;</code>.",
      pipe4Step: "04 · Runtime",
      pipe4Title: "CRuby 4.0 + YJIT + Watchpoints",
      pipe4Desc:
        "Executa métodos patcheados em modo duplo junto ao YJIT, protegidos por <code>ModuleWatchpoint</code>, <code>SingletonWatchpoint</code> e <code>RequireWatchpoint</code>.",

      archStatusNormalBadge: "CAMINHO RÁPIDO NATIVO",
      archStatusNormalText:
        "Métodos elegíveis e templates ERB inteiros rodam em código de máquina Rust <code>-O 3</code> com buffers SIMD NEON/SSE2 enquanto o YJIT continua fazendo inline nos callers YARV.",
      archStatusDeoptBadge: "WATCHPOINT DISPARADO → YARV",
      archStatusDeoptText:
        "Uma gem ou teste reabriu uma classe ou chamou <code>define_method</code>. Watchpoints CFUNC nativos invalidam na hora os caches afetados e devolvem a execução ao CRuby/YJIT.",

      // Features Bento
      featKicker: "Capacidades Principais",
      featTitle: "Ergonomia estilo Bun. Conectado direto no CRuby 4.0.",
      featLead:
        "Seis peças nativas em Rust e um pequeno shim C portátil — mirando direto nos gargalos reais de aplicações Rails.",

      f1Title: "Compilador ERB AOT de Arquivo Inteiro",
      f1Desc:
        "Analisa <code>.html.erb</code> e <code>.turbo_stream.erb</code> via <code>ruby-prism</code>, fundindo tags HTML estáticas e escaping HTML em ARM64 NEON / x86_64 SSE2 direto em buffers Rust nativos.",
      f2Title: "Patching Dual-Mode Ciente do YJIT",
      f2Desc:
        "Com <code>rubun_yjit_dual</code>, o YJIT continua compilando e inlining loops YARV quentes enquanto views ERB AOT, kernels nativos e aceleradores SIMD rodam em velocidade de máquina.",
      f3Title: "Watchpoints Instantâneos de Monkey-Patch",
      f3Desc:
        "Watchpoints CFUNC nativos (<code>ModuleWatchpoint</code>, <code>SingletonWatchpoint</code>, <code>RequireWatchpoint</code>) desotimizam automaticamente os caches afetados se alguma gem reabrir classes em runtime.",
      f4Title: "Aceleradores Rails em SIMD e Nativos do SO",
      f4Desc:
        "Encoder <code>ActiveSupport::JSON</code> single-pass em NEON/SSE2, <code>FileUpdateChecker</code> via <code>kqueue</code>/<code>inotify</code>, trie compilada do roteador <code>Journey</code>, fast paths para <code>ActiveRecord</code> / <code>SQLite3</code> / <code>PostgreSQL</code>, <code>SafeBuffer</code>, <code>Rack::ETag</code> e <code>CookieStore</code>.",
      f5Title: "Cache Incremental em .rlib por Conteúdo",
      f5Desc:
        "<code>--cache-dir</code> divide sua aplicação e gems em partes <code>.rlib</code> com hash de conteúdo para que editar 1 arquivo recompile em <code>0.03s</code> com paridade exata de <code>-O 3</code>.",
      f6Title: "Gem Plug-and-Play & Inspetor",
      f6Desc:
        "Uma linha no <code>Gemfile</code>, padrões seguros (<code>tests = true</code>, <code>server = false</code>, <code>yjit_in_tests = false</code>), relatório JSON com <code>rubun analyze</code> e kill switch instantâneo <code>RUBUN_DISABLE=1</code>.",

      // Benchmarks
      benchKicker: "Benchmarks Verificados",
      benchTitle: "Dois benchmarks: escala interna real e suíte de CI reproduzível.",
      benchLead:
        "Compare <code>rubun +YJIT</code> contra <code>CRuby 4.0.10 +YJIT</code> em dois conjuntos: <strong><code>aboard</code></strong> (uma aplicação Rails 8.1 interna em 36 rotas) e <strong><code>bench/ci_rails_app</code></strong> (o app Rails 8.1 + SQLite sintético reproduzível do repositório).",
      dsAboardPill: "App Interno · 36 Rotas",
      dsAboardState: "● Visualizando",
      dsViewing: "● Visualizando",
      dsInspect: "Clique para ver →",
      dsAboardSub: "Uma aplicação Rails 8.1 interna",
      dsAboardScope: "~950 arquivos Ruby · ~570 views ERB · ~5 GB banco SQLite · RAILS_ENV=production",
      dsAboardC1: "-29.9% CPU mediano",
      dsAboardC2: "-35.4% CPU em ERB",
      dsAboardC3: "-28.8% boot",
      dsAboardC4: "-42.2 MB RSS",
      dsAboardC5: "Paridade 36/36 OK",
      dsCiPill: "App CI Reproduzível · 9 Rotas",
      dsCiState: "Clique para ver →",
      dsCiSub: "App Rails 8.1 + SQLite sintético isolado",
      dsCiScope: "Linux x86_64 · Puma 1w/1t · RAILS_ENV=production · Mediana de 3 rodadas A/B",
      dsCiC1: "+48.9% req/s ERB",
      dsCiC2: "rebuild 0.03s",
      dsCiC3: "-14.3% Minitest",
      dsCiC4: "9/9 rotas RPS",
      aboardTopDesc: "Uma aplicação Rails 8.1 interna · 36 rotas · CRuby 4.0.10 +YJIT vs rubun +YJIT",
      aboardLegendCpu: "Redução mediana de tempo de CPU",
      aboardLegendInstr: "Redução mediana de instruções executadas",
      abK1Kicker: "CPU Mediano (36 Rotas)",
      abK1Val: "-29.9%",
      abK1Note: "-33.2% instruções · -29.1% ciclos de CPU",
      abK2Kicker: "Tempo de Boot (+YJIT)",
      abK2Val: "5.25s → 3.73s",
      abK2Note: "-28.8% mais rápido no boot a frio",
      abK3Kicker: "Pico de RSS (+YJIT)",
      abK3Val: "439.7 → 397.5 MB",
      abK3Note: "-42.2 MB (-9.6% menos memória de pico)",
      abK4Kicker: "Paridade de Payload",
      abK4Val: "36 / 36 OK",
      abK4Note: "0 diffs de resposta nas 36 rotas",
      abRouteSingular: "rota",
      abRoutePlural: "rotas",
      abBarCpu: "Tempo CPU",
      abBarInstr: "Instruções",
      abUpTo: "até",
      abCpuSuffix: "CPU",
      aboardFootnote:
        "Nota do conjunto: aboard é uma aplicação Rails 8.1 interna (~950 arquivos Ruby, ~570 views ERB, ~5 GB de banco SQLite) medida em RAILS_ENV=production comparando CRuby 4.0.10 +YJIT vs rubun +YJIT nas 36 rotas (paridade 36/36 OK, 0 diffs).",
      tabAll: "Todas as 9 Rotas",
      tabErb: "ERB Pesado (4)",
      tabApi: "API JSON & Sistema (5)",
      legendBaseline: "CRuby 4.0.10 + YJIT",
      legendRubun: "rubun + YJIT (-O 3)",
      barLabelBaseline: "CRuby+YJIT",
      barLabelRubun: "rubun+YJIT",
      reqUnit: "req/s",
      deltaPrefix: "Ganho:",

      t1Kicker: "Build Frio -O 3",
      t1Val: "0.68s",
      t1Note: "App sintético completo + crates de gems",
      t2Kicker: "Rebuild de 1 Arquivo (--cache-dir)",
      t2Val: "0.03s",
      t2Note: "Reaproveitamento de partes .rlib por hash",
      t3Kicker: "Suíte Minitest (YJIT=off)",
      t3Val: "0.91s → 0.78s",
      t3Note: "-14.3% mais rápida do boot ao fim",
      t4Kicker: "Pico de RSS (Tradeoff +YJIT)",
      t4Val: "187.1 → 214.8 MB",
      t4Note: "+27.7 MB de overhead do runtime nativo e código AOT",

      benchFootnote:
        "Ressalva do benchmark sintético: a carga isolada de Rails 8.1 + SQLite (bench/ci_rails_app) não representa tráfego complexo de produção. O pico de RSS sobe +27.7 MB por causa do runtime Rust embutido e seções AOT compiladas.",

      // Comparison Table
      compKicker: "Tradeoffs de Arquitetura",
      compTitle: "Como o rubun se compara ao CRuby + YJIT puro e ao AOT fechado.",
      compLead:
        "Em vez de descartar o ecossistema do CRuby para ter compilação nativa, o rubun trata o CRuby 4.0 + YJIT como rede de segurança dinâmica.",

      thMetric: "Dimensão",
      thCruby: "CRuby 4.0 + YJIT",
      thSpinel: "AOT Mundo Fechado (Spinel)",
      thRubun: "rubun (AOT Híbrido + YJIT)",

      cRow1Label: "Motor de Execução",
      cRow1Cruby: '<span class="cell-pill pill-muted">VM + JIT</span><br>Bytecode YARV + YJIT com versionamento de blocos básicos',
      cRow1Spinel: '<span class="cell-pill pill-muted">Standalone</span><br>VM removida; binário AOT puro',
      cRow1Rubun: '<span class="cell-pill pill-green">Nativo Híbrido + VM</span><br>AOT Rust <code>-O 3</code> + CRuby 4.0 + YJIT embutidos',

      cRow2Label: "Ruby Dinâmico (eval, define_method)",
      cRow2Cruby: '<span class="cell-pill pill-green">100% Suportado</span><br>Semântica nativa da linguagem',
      cRow2Spinel: '<span class="cell-pill pill-red">Rejeitado</span><br>Proibido pelo modelo de mundo fechado',
      cRow2Rubun: '<span class="cell-pill pill-green">100% Suportado</span><br>Fallback transparente para CRuby/YJIT (com flag opcional estilo Bun)',

      cRow3Label: "Gems com Extensão C",
      cRow3Cruby: '<span class="cell-pill pill-green">Compatibilidade Total</span><br>Funciona direto da caixa',
      cRow3Spinel: '<span class="cell-pill pill-red">Limitado / Quebrado</span><br>Exige shims customizados ou reescrita',
      cRow3Rubun: '<span class="cell-pill pill-green">Compatibilidade Total</span><br>ABI padrão de RubyGems e Bundler',

      cRow4Label: "ERB Inteiro & SIMD",
      cRow4Cruby: '<span class="cell-pill pill-muted">Buffers Ruby / String</span><br>Dispatch dinâmico de templates',
      cRow4Spinel: '<span class="cell-pill pill-muted">Limitado</span><br>Sem integração nativa de runtime Rails ERB',
      cRow4Rubun: '<span class="cell-pill pill-green">AOT Fundido + NEON/SSE2</span><br>Buffers ERB inteiros + JSON/HTML SIMD em single-pass',

      cRow5Label: "Segurança de Monkey-Patch",
      cRow5Cruby: '<span class="cell-pill pill-green">Nativa</span><br>Invalidação de métodos no YJIT',
      cRow5Spinel: '<span class="cell-pill pill-red">Não Suportado</span><br>Hierarquia fechada em tempo de compilação',
      cRow5Rubun: '<span class="cell-pill pill-green">Deopt por Watchpoint</span><br>Fallback instantâneo via watchpoints CFUNC',

      cRow6Label: "Prontidão para Produção",
      cRow6Cruby: '<span class="cell-pill pill-green">Validado em Batalha</span><br>Roda Rails em produção no mundo todo',
      cRow6Spinel: '<span class="cell-pill pill-amber">Experimental</span><br>Pesquisa / alvos restritos',
      cRow6Rubun: '<span class="cell-pill pill-red">NÃO USE EM PRODUÇÃO</span><br>Apenas experimento de laboratório 100% vibecodado',

      // Quickstart
      qsKicker: "Teste Localmente (Apenas Lab / Testes)",
      qsTitle: "Uma linha no Gemfile ou CLI standalone.",
      qsLead:
        "Inspecione a elegibilidade das suas gems, teste um build incremental ou compile um script Ruby direto para código de máquina Rust.",
      qsTabGem: "Gem Rails",
      qsTabCli: "CLI Standalone",
      qsTabTest: "Rodar Testes",
      copyBtn: "Copiar",
      copiedBtn: "Copiado!",

      qsGemCaption:
        "Seguro por padrão: ativo apenas nos testes (<code>tests = true</code>, <code>server = false</code>, <code>yjit_in_tests = false</code>). Use <code>RUBUN_DISABLE=1</code> a qualquer hora como kill switch instantâneo.",
      qsCliCaption:
        "Compile o <code>rubun-rs</code> com Cargo, compile scripts Ruby isolados ou gere um binário Rails com cache incremental. Passe <code>--keep-rs</code> para ler cada linha do Rust gerado.",
      qsTestCaption:
        "<code>bundle exec rubun test</code> executa <code>bin/rails test</code> com controle determinístico do YJIT e caminhos AOT compilados — ou desligue tudo na hora com <code>RUBUN_DISABLE=1</code>.",

      qsGemC1: "# Gemfile",
      qsGemC2: "# 1. Inspecione a elegibilidade das gems e fallbacks em JSON",
      qsGemC3: "# 2. Compile o app + gems elegíveis + views ERB (-O 3 + .rubun/cache)",
      qsGemC4: "# config/initializers/rubun.rb (padrões seguros abaixo)",
      qsGemC5: "# ativo em Rails.env.test?",
      qsGemC6: "# opt-in para Puma/servidor",
      qsGemC7: "# pula warmup de JIT nos testes",

      qsCliC1: "# Compile o rubun-rs contra o CRuby 4.0 no seu PATH",
      qsCliC2: "# Compile um executável Ruby nativo standalone",
      qsCliC3: "# Proíba eval em runtime (estilo Bun) + alvo portável p/ Docker",
      qsCliC4: "# Compile um app Rails + views ERB com cache incremental .rlib",

      qsTestC1: "# Rode a suíte Minitest via rubun (respeita config.yjit_in_tests)",
      qsTestC2: "# Sobrescreva o YJIT explicitamente para um teste A/B",
      qsTestC3: "# Veja toolchain atual, configuração e status da lib compilada",
      qsTestC4: "# Kill switch instantâneo — desativa o rubun sem mexer no código",
      tagRebuild: "rebuild em 0.03s",
      tagHtmlFusion: "Fusão HTML",
      tagRlibCache: "cache .rlib",
      tagCShim: "shim C ABI",
      tagYjitInline: "Inlining YJIT",
      tagRlibParts: "partes .rlib",

      // Honest Truth
      honestBadge: "⚠ Aviso Brutalmente Honesto",
      honestTitle: "Por Que Isso Existe — E Por Que Você NÃO Deve Usar em Produção",
      honestIntro:
        "Vamos pular o marketing exagerado e ser 100% transparentes antes mesmo de você rodar <code>git clone</code>:",
      h1Title: "1. “Eu não entendo NADA de compiladores.”",
      h1Body:
        "Zero formação formal em compiladores. Nenhuma magia de alocação de registradores, zero curso de LLVM IR, zero rigor acadêmico. Tudo começou por pura curiosidade: <em>o que acontece se trouxermos ergonomia nativa estilo Bun para Ruby e Rails sem jogar o CRuby fora?</em>",
      h2Title: "2. 100% Vibecodado de Ponta a Ponta",
      h2Body:
        "Cada camada — o walker de AST <code>ruby-prism</code>, divisor de crates Rust, probe C de offsets de struct do <code>&lt;ruby.h&gt;</code>, kernels de escape em NEON/SSE2 e watchpoints CFUNC — foi construída guiando agentes de IA.",
      h3Title: "3. Testado Apenas em Ambientes Experimentais",
      h3Body:
        "Verificado com uma suíte automatizada de regressão e nosso app sintético isolado de benchmark Rails 8.1 (<code>bench/ci_rails_app</code>). Nunca foi endurecido sob tráfego caótico de produção real, pressão de memória extrema ou entradas hostis.",
      h4Title: "4. Sério: NÃO USE EM PRODUÇÃO",
      h4Body:
        "Clone o repositório, rode benchmarks, passe <code>--keep-rs</code> para estudar o Rust gerado, inspecione o shim C ABI, ria dos casos extremos e mande PRs malucos. Só não coloque seus usuários de produção nisso!",
      honestCta: "Clonar e Explorar no GitHub →",
      honestMit: "Licença MIT · Feito por curiosidade e aprendizado",

      // Footer
      footerTagline: "100% vibecodado · Compilador AOT experimental para Ruby &amp; Rails · Não use em produção.",
      footerLicense: "Licença MIT",
      footerBackTop: "Voltar ao topo ↑"
    }
  };

  let currentLang = "en";
  let currentDataset = "aboard";
  let currentBenchFilter = "all";
  let currentArchMode = "normal";
  let currentTab = "gem";

  function t(key) {
    return (I18N[currentLang] && I18N[currentLang][key]) || I18N.en[key] || "";
  }

  function applyTranslations() {
    document.documentElement.lang = currentLang === "pt-BR" ? "pt-BR" : "en";
    document.title = t("pageTitle");

    const metaDesc = document.querySelector('meta[name="description"]');
    if (metaDesc) {
      metaDesc.setAttribute("content", t("metaDesc"));
    }

    document.querySelectorAll("[data-i18n]").forEach((el) => {
      const key = el.getAttribute("data-i18n");
      if (key && I18N[currentLang][key] !== undefined) {
        el.textContent = I18N[currentLang][key];
      }
    });

    document.querySelectorAll("[data-i18n-html]").forEach((el) => {
      const key = el.getAttribute("data-i18n-html");
      if (key && I18N[currentLang][key] !== undefined) {
        el.innerHTML = I18N[currentLang][key];
      }
    });

    // Update language pill state
    document.querySelectorAll(".lang-btn").forEach((btn) => {
      const active = btn.getAttribute("data-lang") === currentLang;
      btn.classList.toggle("is-active", active);
      btn.setAttribute("aria-pressed", active ? "true" : "false");
    });

    // Update copy buttons if not in copied state
    document.querySelectorAll(".copy-btn").forEach((btn) => {
      if (!btn.classList.contains("is-copied")) {
        const label = btn.querySelector(".copy-label");
        if (label) label.textContent = t("copyBtn");
      }
    });

    renderArchStatus();
    renderDatasetSwitcher();
    renderAboardBenchmarks();
    renderBenchmarks();
  }

  function renderDatasetSwitcher() {
    document.querySelectorAll("[data-bench-dataset]").forEach((card) => {
      const ds = card.getAttribute("data-bench-dataset");
      const active = ds === currentDataset;
      card.classList.toggle("is-active", active);
      card.setAttribute("aria-selected", active ? "true" : "false");
      const indicator = card.querySelector(".dataset-indicator");
      if (indicator) {
        indicator.textContent = active ? t("dsViewing") : t("dsInspect");
      }
    });

    document.querySelectorAll("[data-bench-view]").forEach((view) => {
      const active = view.getAttribute("data-bench-view") === currentDataset;
      view.classList.toggle("is-active", active);
    });
  }

  function renderAboardBenchmarks() {
    const container = document.getElementById("aboard-rows");
    if (!container) return;

    const maxScale = 50; // scales 20%..42% cleanly across bar width
    const html = ABOARD_CATEGORIES.map((cat) => {
      const catName = cat.name[currentLang] || cat.name.en;
      const routeWord = cat.routes === 1 ? t("abRouteSingular") : t("abRoutePlural");
      const cpuWidth = Math.min(98, (cat.cpuPct / maxScale) * 96);
      const instrWidth = Math.min(98, (cat.instrPct / maxScale) * 96);
      const peakBadge = cat.peakCpuPct !== null
        ? `<span class="peak-badge tabular">${t("abUpTo")} -${cat.peakCpuPct.toFixed(1)}% ${t("abCpuSuffix")}</span>`
        : "";

      return `
        <div class="bench-row">
          <div class="bench-row-head">
            <div class="bench-route-wrap">
              <span class="bench-route">${catName}</span>
              <span class="bench-route-desc tabular">(${cat.routes} ${routeWord})</span>
            </div>
            <div class="bench-badges">
              ${peakBadge}
              <span class="speedup-badge tabular">-${cat.cpuPct.toFixed(1)}% ${t("abCpuSuffix")}</span>
            </div>
          </div>
          <div class="bench-bars">
            <div class="bar-track-row">
              <span class="bar-label is-rubun" style="color:#6ee7b7;">${t("abBarCpu")}</span>
              <div class="bar-track">
                <div class="bar-fill cpu-saved" style="width: ${cpuWidth.toFixed(1)}%"></div>
              </div>
              <span class="bar-val is-rubun tabular">-${cat.cpuPct.toFixed(1)}%</span>
            </div>
            <div class="bar-track-row">
              <span class="bar-label">${t("abBarInstr")}</span>
              <div class="bar-track">
                <div class="bar-fill instr-saved" style="width: ${instrWidth.toFixed(1)}%"></div>
              </div>
              <span class="bar-val tabular">-${cat.instrPct.toFixed(1)}%</span>
            </div>
          </div>
        </div>
      `;
    }).join("");

    container.innerHTML = html;
  }

  function renderArchStatus() {
    const banner = document.getElementById("arch-status-banner");
    const badge = document.getElementById("arch-status-badge");
    const text = document.getElementById("arch-status-text");
    const node4 = document.getElementById("pipe-node-4");
    const btnNormal = document.getElementById("arch-btn-normal");
    const btnDeopt = document.getElementById("arch-btn-deopt");
    if (!banner || !badge || !text) return;

    const isDeopt = currentArchMode === "deopt";
    banner.classList.toggle("is-deopt", isDeopt);
    badge.textContent = isDeopt ? t("archStatusDeoptBadge") : t("archStatusNormalBadge");
    text.innerHTML = isDeopt ? t("archStatusDeoptText") : t("archStatusNormalText");

    if (node4) {
      node4.classList.toggle("is-highlighted", isDeopt);
      node4.classList.toggle("is-native-active", !isDeopt);
    }
    if (btnNormal && btnDeopt) {
      btnNormal.classList.toggle("is-active", !isDeopt);
      btnDeopt.classList.toggle("is-active", isDeopt);
    }
  }

  function renderBenchmarks() {
    const container = document.getElementById("bench-rows");
    if (!container) return;

    const items = BENCHMARKS.filter((item) =>
      currentBenchFilter === "all" ? true : item.category === currentBenchFilter
    );

    const html = items
      .map((item) => {
        const rubunWidth = 96;
        const crubyWidth = Math.max(8, (item.cruby / item.rubun) * rubunWidth);
        const delta = (item.rubun - item.cruby).toFixed(1);
        const routeDesc = item.desc[currentLang] || item.desc.en;

        return `
          <div class="bench-row">
            <div class="bench-row-head">
              <div class="bench-route-wrap">
                <span class="bench-route">${item.route}</span>
                <span class="bench-route-desc">${routeDesc}</span>
              </div>
              <div class="bench-badges">
                <span class="delta-tooltip tabular">${t("deltaPrefix")} +${delta} ${t("reqUnit")}</span>
                <span class="speedup-badge tabular">${item.pct} · ${item.mult}</span>
              </div>
            </div>
            <div class="bench-bars">
              <div class="bar-track-row">
                <span class="bar-label">${t("barLabelBaseline")}</span>
                <div class="bar-track">
                  <div class="bar-fill cruby" style="width: ${crubyWidth.toFixed(1)}%"></div>
                </div>
                <span class="bar-val tabular">${item.cruby.toLocaleString("en-US", { minimumFractionDigits: 1, maximumFractionDigits: 1 })} <small class="t-dim">${t("reqUnit")}</small></span>
              </div>
              <div class="bar-track-row">
                <span class="bar-label is-rubun">${t("barLabelRubun")}</span>
                <div class="bar-track">
                  <div class="bar-fill rubun" style="width: ${rubunWidth}%"></div>
                </div>
                <span class="bar-val is-rubun tabular">${item.rubun.toLocaleString("en-US", { minimumFractionDigits: 1, maximumFractionDigits: 1 })} <small class="t-dim">${t("reqUnit")}</small></span>
              </div>
            </div>
          </div>
        `;
      })
      .join("");

    container.innerHTML = html;
  }

  function setupInteractions() {
    // Language switcher
    document.querySelectorAll(".lang-btn").forEach((btn) => {
      btn.addEventListener("click", () => {
        const nextLang = btn.getAttribute("data-lang") === "pt-BR" ? "pt-BR" : "en";
        if (nextLang !== currentLang) {
          currentLang = nextLang;
          try {
            localStorage.setItem("rubun_lang", currentLang);
          } catch (_) {}
          applyTranslations();
        }
      });
    });

    // Architecture mode toggle
    const btnNormal = document.getElementById("arch-btn-normal");
    const btnDeopt = document.getElementById("arch-btn-deopt");
    if (btnNormal && btnDeopt) {
      btnNormal.addEventListener("click", () => {
        currentArchMode = "normal";
        renderArchStatus();
      });
      btnDeopt.addEventListener("click", () => {
        currentArchMode = "deopt";
        renderArchStatus();
      });
    }

    // Benchmark dataset cards
    document.querySelectorAll("[data-bench-dataset]").forEach((card) => {
      card.addEventListener("click", () => {
        const nextDataset = card.getAttribute("data-bench-dataset");
        if (nextDataset && nextDataset !== currentDataset) {
          currentDataset = nextDataset;
          renderDatasetSwitcher();
        }
      });
    });

    // Benchmark filter tabs
    document.querySelectorAll("[data-bench-filter]").forEach((btn) => {
      btn.addEventListener("click", () => {
        currentBenchFilter = btn.getAttribute("data-bench-filter") || "all";
        document.querySelectorAll("[data-bench-filter]").forEach((other) => {
          other.classList.toggle("is-active", other === btn);
        });
        renderBenchmarks();
      });
    });

    // Quickstart code tabs
    document.querySelectorAll("[data-code-tab]").forEach((tab) => {
      tab.addEventListener("click", () => {
        currentTab = tab.getAttribute("data-code-tab") || "gem";
        document.querySelectorAll("[data-code-tab]").forEach((other) => {
          other.classList.toggle("is-active", other === tab);
        });
        document.querySelectorAll(".code-pane").forEach((pane) => {
          pane.classList.toggle("is-active", pane.getAttribute("data-code-pane") === currentTab);
        });
      });
    });

    // Copy buttons
    document.querySelectorAll(".copy-btn").forEach((btn) => {
      btn.addEventListener("click", async () => {
        const pane = document.querySelector(`.code-pane[data-code-pane="${currentTab}"] pre`);
        if (!pane) return;
        const rawText = pane.innerText;
        try {
          if (navigator.clipboard && navigator.clipboard.writeText) {
            await navigator.clipboard.writeText(rawText);
          } else {
            const ta = document.createElement("textarea");
            ta.value = rawText;
            ta.style.position = "fixed";
            ta.style.opacity = "0";
            document.body.appendChild(ta);
            ta.select();
            document.execCommand("copy");
            document.body.removeChild(ta);
          }
          btn.classList.add("is-copied");
          const label = btn.querySelector(".copy-label");
          if (label) label.textContent = t("copiedBtn");
          setTimeout(() => {
            btn.classList.remove("is-copied");
            if (label) label.textContent = t("copyBtn");
          }, 1800);
        } catch (_) {}
      });
    });
  }

  document.addEventListener("DOMContentLoaded", () => {
    // ALWAYS default to English on first visit; honor explicit saved pt-BR choice
    try {
      const saved = localStorage.getItem("rubun_lang");
      currentLang = saved === "pt-BR" ? "pt-BR" : "en";
    } catch (_) {
      currentLang = "en";
    }

    setupInteractions();
    applyTranslations();
  });
})();
