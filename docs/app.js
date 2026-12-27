(() => {
  const ABOARD_RPS_MIXES = [
    {
      id: "prod_c6",
      rubunMult: 1.43,
      rhMult: 2.15,
      comboMult: 3.18,
      vsRubun: "2.21×",
      cpuSpeedup: "3.26×",
      p95Speedup: "2.69×",
      rpsStr: "25.9 → 82.4 req/s",
      name: {
        en: "Production Mix (c=6)",
        "pt-BR": "Mix Produção (c=6)"
      }
    },
    {
      id: "prod_c12",
      rubunMult: 1.55,
      rhMult: 2.33,
      comboMult: 3.59,
      vsRubun: "2.33×",
      cpuSpeedup: "3.59×",
      p95Speedup: "3.48×",
      rpsStr: "24.9 → 89.3 req/s",
      name: {
        en: "Production Mix (c=12)",
        "pt-BR": "Mix Produção (c=12)"
      }
    },
    {
      id: "html_c6",
      rubunMult: 1.42,
      rhMult: 2.98,
      comboMult: 3.61,
      vsRubun: "2.55×",
      cpuSpeedup: "3.65×",
      p95Speedup: "9.82×",
      rpsStr: "12.8 → 46.4 req/s",
      name: {
        en: "HTML Mix (c=6)",
        "pt-BR": "Mix HTML (c=6)"
      }
    }
  ];

  const ABOARD_CATEGORIES = [
    {
      id: "html_erb",
      routes: 20,
      rubunVsRails: 1.47,
      rhVsRails: 3.55,
      comboVsRails: 4.73,
      comboVsRubun: 3.22,
      comboVsRh: 1.33,
      bestStr: "14.97×",
      name: {
        en: "HTML / ERB Views",
        "pt-BR": "Views HTML / ERB"
      }
    },
    {
      id: "internal_polling",
      routes: 4,
      rubunVsRails: 1.38,
      rhVsRails: 4.10,
      comboVsRails: 4.46,
      comboVsRubun: 3.24,
      comboVsRh: 1.09,
      bestStr: "6.81×",
      name: {
        en: "Internal Polling / API",
        "pt-BR": "Polling Interno / API"
      }
    },
    {
      id: "rest_json",
      routes: 4,
      rubunVsRails: 1.69,
      rhVsRails: 2.36,
      comboVsRails: 4.18,
      comboVsRubun: 2.48,
      comboVsRh: 1.77,
      bestStr: "6.07×",
      name: {
        en: "REST JSON API",
        "pt-BR": "API REST JSON"
      }
    },
    {
      id: "json_rpc",
      routes: 7,
      rubunVsRails: 1.36,
      rhVsRails: 2.69,
      comboVsRails: 3.97,
      comboVsRubun: 2.92,
      comboVsRh: 1.47,
      bestStr: "5.03×",
      name: {
        en: "JSON-RPC Endpoints",
        "pt-BR": "Endpoints JSON-RPC"
      }
    },
    {
      id: "healthcheck",
      routes: 1,
      rubunVsRails: 1.21,
      rhVsRails: 2.51,
      comboVsRails: 2.73,
      comboVsRubun: 2.25,
      comboVsRh: 1.09,
      bestStr: "1.27→0.47ms",
      name: {
        en: "Healthcheck",
        "pt-BR": "Healthcheck"
      }
    }
  ];

  const COMBO_ROUTES = [
    {
      id: "sql_api",
      status: 200,
      rubunVsRails: 1.91,
      rhC0VsRails: 2.08,
      comboC0VsRails: 3.72,
      comboC0VsRh: 1.79,
      rhC1VsRails: 2.05,
      comboC1VsRails: 3.79,
      comboC1VsRh: 1.85,
      name: { en: "Read-Only SQLite Query API", "pt-BR": "API SQLite Somente-Leitura" }
    },
    {
      id: "landing_html",
      status: 200,
      rubunVsRails: 1.48,
      rhC0VsRails: 4.32,
      comboC0VsRails: 5.77,
      comboC0VsRh: 1.34,
      rhC1VsRails: 4.17,
      comboC1VsRails: 5.83,
      comboC1VsRh: 1.40,
      name: { en: "Landing HTML / ERB", "pt-BR": "Página Inicial HTML / ERB" }
    },
    {
      id: "landing_cookie",
      status: 200,
      rubunVsRails: 1.51,
      rhC0VsRails: 4.25,
      comboC0VsRails: 5.69,
      comboC0VsRh: 1.34,
      rhC1VsRails: 4.12,
      comboC1VsRails: 5.75,
      comboC1VsRh: 1.39,
      name: { en: "Landing HTML (Encrypted Session Cookie)", "pt-BR": "Página Inicial (Cookie Criptografado)" }
    },
    {
      id: "editor_html",
      status: 200,
      rubunVsRails: 1.52,
      rhC0VsRails: 3.20,
      comboC0VsRails: 5.59,
      comboC0VsRh: 1.75,
      rhC1VsRails: 3.26,
      comboC1VsRails: 5.66,
      comboC1VsRh: 1.73,
      name: { en: "Dynamic HTML View", "pt-BR": "View HTML Dinâmica" }
    },
    {
      id: "redirect_302",
      status: 302,
      rubunVsRails: 1.76,
      rhC0VsRails: 2.98,
      comboC0VsRails: 4.57,
      comboC0VsRh: 1.54,
      rhC1VsRails: 3.06,
      comboC1VsRails: 4.45,
      comboC1VsRh: 1.45,
      name: { en: "Redirect Endpoint (302)", "pt-BR": "Endpoint de Redirecionamento (302)" }
    },
    {
      id: "json_rpc",
      status: 200,
      rubunVsRails: 1.51,
      rhC0VsRails: 3.37,
      comboC0VsRails: 4.77,
      comboC0VsRh: 1.41,
      rhC1VsRails: 3.38,
      comboC1VsRails: 4.75,
      comboC1VsRh: 1.41,
      name: { en: "JSON-RPC Endpoint", "pt-BR": "Endpoint JSON-RPC" }
    },
    {
      id: "hosted_a",
      status: 200,
      xSendfile: true,
      rubunVsRails: 1.50,
      rhC0VsRails: 2.06,
      comboC0VsRails: 2.77,
      comboC0VsRh: 1.35,
      rhC1VsRails: 12.76,
      comboC1VsRails: 16.39,
      comboC1VsRh: 1.28,
      name: { en: "Static File Route A", "pt-BR": "Rota de Arquivo Estático A" }
    },
    {
      id: "hosted_b",
      status: 200,
      xSendfile: true,
      rubunVsRails: 1.48,
      rhC0VsRails: 1.99,
      comboC0VsRails: 2.65,
      comboC0VsRh: 1.33,
      rhC1VsRails: 12.67,
      comboC1VsRails: 15.86,
      comboC1VsRh: 1.25,
      name: { en: "Static File Route B", "pt-BR": "Rota de Arquivo Estático B" }
    },
    {
      id: "hosted_404",
      status: 404,
      rubunVsRails: 1.31,
      rhC0VsRails: 1.73,
      comboC0VsRails: 2.44,
      comboC0VsRh: 1.41,
      rhC1VsRails: 1.74,
      comboC1VsRails: 2.53,
      comboC1VsRh: 1.46,
      name: { en: "Static Asset Miss (404)", "pt-BR": "Arquivo Estático Ausente (404)" }
    },
    {
      id: "api_info",
      status: 200,
      rubunVsRails: 1.78,
      rhC0VsRails: 4.33,
      comboC0VsRails: 5.77,
      comboC0VsRh: 1.33,
      rhC1VsRails: 4.23,
      comboC1VsRails: 5.59,
      comboC1VsRh: 1.32,
      name: { en: "API Metadata Endpoint", "pt-BR": "Endpoint de Metadados API" }
    },
    {
      id: "health",
      status: 200,
      rubunVsRails: 1.74,
      rhC0VsRails: 3.10,
      comboC0VsRails: 4.29,
      comboC0VsRh: 1.38,
      rhC1VsRails: 3.05,
      comboC1VsRails: 4.41,
      comboC1VsRh: 1.44,
      name: { en: "Healthcheck", "pt-BR": "Healthcheck" }
    },
    {
      id: "script_a",
      status: 200,
      rubunVsRails: 1.21,
      rhC0VsRails: 2.49,
      comboC0VsRails: 2.87,
      comboC0VsRh: 1.15,
      rhC1VsRails: 2.40,
      comboC1VsRails: 2.89,
      comboC1VsRh: 1.20,
      name: { en: "Text / Script Endpoint A", "pt-BR": "Endpoint Texto / Script A" }
    },
    {
      id: "script_b",
      status: 200,
      rubunVsRails: 1.25,
      rhC0VsRails: 2.84,
      comboC0VsRails: 3.31,
      comboC0VsRh: 1.17,
      rhC1VsRails: 2.67,
      comboC1VsRails: 3.16,
      comboC1VsRh: 1.18,
      name: { en: "Text / Script Endpoint B", "pt-BR": "Endpoint Texto / Script B" }
    },
    {
      id: "method_405",
      status: 405,
      rubunVsRails: 1.74,
      rhC0VsRails: 4.36,
      comboC0VsRails: 6.05,
      comboC0VsRh: 1.39,
      rhC1VsRails: 4.26,
      comboC1VsRails: 5.97,
      comboC1VsRh: 1.40,
      name: { en: "Method Not Allowed (405)", "pt-BR": "Método Não Permitido (405)" }
    },
    {
      id: "miss_a",
      status: 404,
      rubunVsRails: 1.90,
      rhC0VsRails: 3.01,
      comboC0VsRails: 3.82,
      comboC0VsRh: 1.27,
      rhC1VsRails: 2.87,
      comboC1VsRails: 3.87,
      comboC1VsRh: 1.35,
      name: { en: "Route Miss A (404)", "pt-BR": "Rota Inexistente A (404)" }
    },
    {
      id: "miss_b",
      status: 404,
      rubunVsRails: 1.70,
      rhC0VsRails: 3.11,
      comboC0VsRails: 4.20,
      comboC0VsRh: 1.35,
      rhC1VsRails: 3.04,
      comboC1VsRails: 4.06,
      comboC1VsRh: 1.33,
      name: { en: "Route Miss B (404)", "pt-BR": "Rota Inexistente B (404)" }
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
      pageTitle: "rubun — we can fix everything (including Rails performance)",
      metaDesc:
        "If we can vibe-code an entire operating system in the age of agents, surely “we can fix everything” includes Rails performance. rubun compiles Ruby methods, gems, and whole ERB views to native Rust (-O 3) on top of CRuby 4.0 + YJIT. 100% vibecoded experiment — do not use in production.",

      // Top Warning Strip
      warnBadge: "Experiment Only · Not for Prod",
      warnText:
        "<strong>ZERO</strong> compiler background — <strong>100% vibecoded</strong>, because <em>“we can fix everything”</em> shouldn’t stop at the OS.",
      warnLink: "Read the confession →",

      // Navbar
      brandBadge: "experimental",
      navThesis: "The Thesis",
      navFixes: "What We Fixed",
      navBench: "Benchmarks",
      navArch: "How It Works",
      navStart: "Try It",
      navHonest: "Not for Prod",
      navGitHub: "GitHub",

      // Hero
      heroEyebrow: "The Age of Agents · CRuby 4.0 + YJIT + Rust",
      heroDiffDel: "just the OS",
      heroDiffIns: "everything",
      heroTitle:
        '<span class="sr-only">We can fix everything. </span><span class="hero-punch-line gradient-text">Including Rails performance.</span>',
      heroEcho:
        "every slow ERB view, every allocation spike, every middleware paper cut.",
      heroSubtitle:
        "In the age of agents, if you can vibe-code an entire operating system, surely <strong>“we can fix everything”</strong> still leaves room for Rails. <code>rubun</code> is a Bun-inspired AOT compiler that patches <code>-O 3</code> native Rust &amp; SIMD straight onto <strong>CRuby 4.0 + YJIT</strong> — keeping 100% of dynamic Ruby alive.",
      ctaBench: "See the Proof ↓",
      ctaGitHub: "View on GitHub →",
      ctaQuickstart: "Try Locally",
      heroCallout:
        "<strong>Full honesty:</strong> I know <strong>NOTHING about compilers</strong>. This is 100% vibecoded and tested only in labs. Clone it, inspect <code>--keep-rs</code>, run the benchmarks — <strong>never put production traffic on it.</strong>",

      // Hero Receipt Card (pure aboard 4-way GCP metrics + clearly labeled ci_rails_app CLI workflow)
      receiptTitle: "rubun v0.4.50 // rails 8.1 + roundhouse receipt",
      receiptDataset: "aboard · GCP n2-standard-8 · 4-way · 13.4 GB SQLite",
      receiptParity: "36/36 HTTP 200 · 36/36 faster · 0 errors",
      rStat1Label: "roundhouse + rubun vs Rails",
      rStat1Sub: "4.56× less CPU · up to 14.97× ERB",
      rStat2Label: "vs Rails + rubun (36-route p50)",
      rStat2Sub: "3.14× less CPU · 36/36 wins",
      rStat3Label: "Rails + rubun vs Rails + YJIT",
      rStat3Sub: "1.45× less CPU · 36/36 faster",
      rStat4Label: "Prod Mix throughput (c=12)",
      rStat4Sub: "89.3 vs 24.9 req/s · 3.61× HTML Mix",
      termHeader: "# bench/ci_rails_app (reproducible local workflow)",
      termCmd1: "bundle exec rubun build",
      termOut2: "✓ cold -O 3 build in 0.68s → rubun/ci_rails_app_aot.so",
      termCmd2: "touch app/models/column.rb && bundle exec rubun build",
      termOut3: "▸ cache hit (--cache-dir): 1-file incremental rebuild in 0.03s",
      termCmd3: "RUBUN_DISABLE=1 bin/rails server",
      termOut5: "▸ instant kill switch — back to pure CRuby + YJIT",

      // Thesis
      thesisKicker: "The Manifesto",
      thesisTitle:
        'Don’t leave Rails for speed. <span class="gradient-text">Fix Rails.</span>',
      thesisLead:
        "Turns out the age of agents really does mean <em>“we can fix everything”</em> — not just Linux desktops, window managers, and OS paper cuts. You don’t have to leave Rails or rewrite it in another language to run fast.",
      th1Tag: "The Old Excuse",
      th1Title: "“Rails is great until it gets slow — then rewrite it.”",
      th1Desc:
        "For twenty years, teams were told slow ERB rendering, object churn, and middleware overhead were the permanent tax you paid for Ruby’s developer happiness.",
      th2Tag: "The New Mantra",
      th2Title: "“We can fix everything.”",
      th2Desc:
        'If agents let you vibe-code an entire Linux desktop — fixing every missing app, every incompatibility, every paper cut (<a class="inline-ext-link" href="https://wecanfixeverything.com/" target="_blank" rel="noopener noreferrer">wecanfixeverything.com</a>) — then nothing is off limits anymore. Not even Rails’ oldest bottlenecks.',
      th3Tag: "Back to Rails",
      th3Title: "Fix the hot paths in Rust. Keep CRuby alive.",
      th3Desc:
        "While the desktop gets its revolution, <code>rubun</code> points that exact same agentic energy at the stack that brought us here: compile Ruby methods, gems, and whole ERB templates to <code>-O 3</code> Rust + SIMD right over CRuby 4.0 + YJIT — and deopt instantly if Ruby gets dynamic.",

      // What We Fixed
      fixesKicker: "What We Fixed",
      fixesTitle: "Six Rails bottlenecks we refused to call “just how Ruby works.”",
      fixesLead:
        "Every layer of rubun attacks a concrete, profiled Rails CPU or allocation tax — in portable Rust, a tiny C ABI shim, and NEON/SSE2 SIMD.",
      f1FixPill: "Fixed: ERB String & Escape Churn",
      f1Title: "Whole-File AOT ERB Compiler",
      f1Desc:
        "Parses <code>.html.erb</code> and <code>.turbo_stream.erb</code> via <code>ruby-prism</code>, fusing static HTML chunks and ARM64 NEON / x86_64 SSE2 HTML escaping straight into native Rust output buffers.",
      f2FixPill: "Fixed: AOT Fighting YJIT",
      f2Title: "YJIT-Aware Dual-Mode Patching",
      f2Desc:
        "Via <code>rubun_yjit_dual</code>, YJIT keeps compiling and inlining hot YARV callers while AOT ERB views, native kernels, and SIMD accelerators run at compiled machine-code speed.",
      f3FixPill: "Fixed: “AOT Breaks Dynamic Ruby”",
      f3Title: "Instant Monkey-Patch Watchpoints",
      f3Desc:
        "Native CFUNC watchpoints (<code>ModuleWatchpoint</code>, <code>SingletonWatchpoint</code>, <code>RequireWatchpoint</code>) automatically deoptimize affected caches the moment any gem reopens a class or calls <code>define_method</code>.",
      f4FixPill: "Fixed: Middleware, JSON & DB Tax",
      f4Title: "SIMD & OS-Native Rails Accelerators",
      f4Desc:
        "Single-pass NEON/SSE2 <code>ActiveSupport::JSON</code> encoder, <code>kqueue</code>/<code>inotify</code> <code>FileUpdateChecker</code>, compiled <code>Journey</code> router trie, <code>ActiveRecord</code> / <code>SQLite3</code> / <code>PostgreSQL</code> fast paths, <code>SafeBuffer</code>, <code>Rack::ETag</code>, and <code>CookieStore</code>.",
      f5FixPill: "Fixed: Slow Rust Rebuild Loops",
      f5Title: "Content-Addressed .rlib Cache",
      f5Desc:
        "<code>--cache-dir</code> splits your application and bundled gems into content-hashed <code>.rlib</code> parts so editing 1 file rebuilds in <code>0.03s</code> with full <code>-O 3</code> optimization parity.",
      f6FixPill: "Fixed: All-or-Nothing Adoption Risk",
      f6Title: "Drop-In Rails Gem & Instant Kill Switch",
      f6Desc:
        "One <code>Gemfile</code> entry, safe defaults (<code>tests = true</code>, <code>server = false</code>, <code>yjit_in_tests = false</code>), <code>rubun analyze</code> JSON reports, and <code>RUBUN_DISABLE=1</code> to bail out instantly.",

      // Benchmarks
      benchKicker: "Proof, Not Vibes",
      benchTitle: "Measured against CRuby 4.0.10 + YJIT — on real scale and reproducible CI.",
      benchLead:
        "Compare <code>rubun v0.4.50 +YJIT</code> against stock <code>CRuby 4.0.10 +YJIT</code> — and stacked with <code>roundhouse --target ruby</code> — across three datasets: <strong><code>aboard</code></strong> (1,054 Ruby files + 6 gems, 626 ERB views, 13.4 GB SQLite, 36 routes — full 4-way stack comparison), <strong><code>roundhouse + rubun</code></strong> (internal Rails 8.1 app: 75 Ruby files, 13 ERB views, 133 gems, 16 routes — 6-way stack comparison), and <strong><code>bench/ci_rails_app</code></strong> (reproducible synthetic CI app).",
      dsAboardPill: "Official GCP · 4-Way · 36/36 Parity",
      dsViewing: "● Viewing",
      dsInspect: "Click to inspect →",
      dsAboardSub: "An internal Rails 8.1 application · rubun v0.4.50",
      dsAboardScope: "1,054 Ruby files (+6 gems) · 626 ERB views · 13.4 GB SQLite DB · 3w×3t +YJIT",
      dsAboardC1: "4.41× combo vs Rails",
      dsAboardC2: "3.04× vs Rails+rubun",
      dsAboardC3: "1.45× rubun vs Rails",
      dsAboardC4: "3.59× Prod Mix c=12",
      dsAboardC5: "Up to 14.97× ERB",
      dsComboPill: "Official GCP · 6-Way · 96/96 Parity",
      dsComboSub: "An internal Rails 8.1 application · 16 routes · rubun v0.4.50",
      dsComboScope: "75 Ruby files (~9.4k LOC) · 13 ERB views · 133 gems · Ruby 4.0.10 --enable-shared",
      dsComboC1: "5.10× combo vs Rails",
      dsComboC2: "1.38×–1.39× combo vs RH",
      dsComboC3: "1.57× rubun vs Rails",
      dsComboC4: "Up to 16.39× static",
      comboTabC1: "Prod Default (cache=1)",
      comboTabC0: "Uncached (cache=0)",
      comboLegRails: "Rails 8.1 + YJIT (1.00×)",
      comboLegRubun: "Rails + rubun",
      comboLegRh: "roundhouse --target ruby",
      comboLegCombo: "roundhouse + rubun",
      comboK1Title: "roundhouse + rubun vs Rails",
      comboK2Title: "roundhouse + rubun vs RH",
      comboK3Title: "roundhouse only vs Rails",
      comboK4Title: "rubun only (Rails) vs Rails",
      comboK1SubC1: "16-route geomean · 5.23× less CPU · up to 16.39× (5.83× HTML)",
      comboK1SubC0: "16-route geomean · up to 6.05×",
      comboK2SubC1: "16/16 faster · 1.18×–1.85× (1.41× less CPU)",
      comboK2SubC0: "16/16 faster · 1.15×–1.79× (1.40× less CPU)",
      comboK3SubC1: "16-route geomean (cache=1)",
      comboK3SubC0: "16-route geomean (cache=0)",
      comboK4Sub: "16/16 faster · 1.64× less CPU · up to 1.91×",
      comboBadgeVsRh: "vs roundhouse",
      comboBadgeVsRails: "vs Rails",
      comboBadgeVsRubun: "vs Rails+rubun",
      comboSendfileTag: "Rails: X-Sendfile",
      comboNote:
        "<strong>Stacking AOT layers (zero app edits, <code>rubun v0.4.50</code>):</strong> <code>rubun v0.4.50</code> accelerates stock <strong>Rails 8.1 + YJIT</strong> by <strong>1.57×</strong> geomean (<strong>16/16 faster</strong>, <strong>1.64×</strong> less CPU, up to <strong>1.91×</strong> RPS / <strong>2.12×</strong> less CPU on SQLite reads). Combining <strong><code>roundhouse --target ruby</code> + <code>rubun</code></strong> beats standalone <code>roundhouse --target ruby</code> on <strong>16/16 routes</strong> — <strong>1.38×</strong> uncached (<strong>1.40×</strong> less CPU) and <strong>1.39×</strong> with response cache on (<strong>1.41×</strong> less CPU, up to <strong>1.85×</strong> on SQL API and <strong>1.73×</strong> on Dynamic HTML) — reaching <strong>5.10×</strong> geomean (<strong>5.23×</strong> less CPU, up to <strong>16.39×</strong> static / <strong>5.83×</strong> HTML) over stock Rails 8.1 + YJIT.",
      cbT1Kicker: "Rails + rubun Boot",
      cbT1Note: "474 Ruby + 98 ERB (2,278 AOT, 11.7 MB .so in 12.6s)",
      cbT2Kicker: "roundhouse + rubun Boot",
      cbT2Note: "+0.02s loading 4,761 AOT methods (12.1 MB .so in 16.3s)",
      cbT3Kicker: "Idle RSS (1w×3t)",
      cbT3Note: "+14.9 MB over standalone roundhouse (Rails: 130.7 MB)",
      cbT4Kicker: "HTTP Parity & Errors",
      cbT4Note: "100% plain + gzip parity (96/96) · 0 errors across 288 runs",
      comboFootnote:
        "Official isolated GCP dataset (rubun v0.4.50): an internal Rails 8.1 + SQLite application (75 Ruby files / ~9.4k LOC across 21 controllers, 28 services, and 3 models; 13 ERB views / ~1.5k LOC; 133 Bundler gems) benchmarked on n2-standard-8 (Intel Xeon @ 2.80GHz, Linux x86_64, Ruby 4.0.10 --enable-shared +YJIT +jemalloc matching official Docker ruby:4.0.10-slim, Puma 1w/3t pinned to CPUs 0–3, wrk -t4 -c32 pinned to CPUs 4–7) across 3 rotated Latin-square cycles (16 routes including encrypted session cookies with +/%3D). On the two static file routes, stock Rails returns X-Sendfile (0 B body) without a proxy while roundhouse serves full HTML bodies; all 14 dynamic routes are strict body-for-body comparisons (0 errors, 96/96 plain + gzip parity).",
      dsCiPill: "Reproducible CI App · 9 Routes",
      dsCiSub: "Isolated synthetic Rails 8.1 + SQLite app",
      dsCiScope: "Linux x86_64 · Puma 1w/1t · RAILS_ENV=production · Median of 3 A/B rounds",
      dsCiC1: "1.49× ERB req/s",
      dsCiC2: "0.03s rebuild",
      dsCiC3: "1.17× Minitest",
      dsCiC4: "9/9 routes faster",
      aboardTopDesc: "An internal Rails 8.1 application · GCP n2-standard-8 (3w×3t) · 4-way on rubun v0.4.50 +YJIT",
      rpsSectionTitle: "Multi-Worker Throughput (3 Puma workers × 3 threads · 3 Latin-Square Cycles)",
      rpsSteadyNote: "Fixed-queue followup: Prod c=6 3.18× · Prod c=12 3.16× · HTML c=6 3.50×",
      rpsBaselineLbl: "Rails+YJIT",
      rpsRubunLbl: "Rails+rubun",
      rpsRhLbl: "roundhouse",
      rpsComboLbl: "RH + rubun",
      rpsFasterWord: "faster",
      rpsVsRubunLabel: "vs Rails+rubun:",
      rpsCpuLabel: "CPU/req:",
      rpsLessWord: "less",
      rpsP95Label: "p95:",
      abK1Kicker: "roundhouse + rubun vs Rails",
      abK1Val: "4.41× faster",
      abK1Note: "36-route p50 geomean · 4.56× less CPU · up to 14.97×",
      abK2Kicker: "vs Rails + rubun (36/36)",
      abK2Val: "3.04× faster",
      abK2Note: "36/36 wins · 3.14× less CPU · 1.36× vs roundhouse",
      abK3Kicker: "Rails + rubun vs Rails",
      abK3Val: "1.45× faster",
      abK3Note: "36/36 faster · 1.45× less CPU · up to 2.18×",
      abK4Kicker: "HTTP 200 Parity & Errors",
      abK4Val: "36 / 36 OK",
      abK4Note: "0 errors across 3 Latin-square + 2 fixed-queue cycles",
      abRouteSingular: "route",
      abRoutePlural: "routes",
      abBestP50Lbl: "Peak:",
      abSummaryTitle: "All Routes (36-route p50 geomean)",
      abSummaryP50: "Combo vs Rails: 4.41× (CPU 4.56×)",
      abSummaryNonDb: "vs Rails+rubun: 3.04× (36/36)",
      abSummaryBest: "Best route: 14.97× faster",
      aboardAmdahl:
        "<strong>Stacking AOT on a 13.4 GB SQLite DB (<code>rubun v0.4.50</code>):</strong> On a real production-sized SQLite database (13.4 GB, 205 boards, 18.4k cards, 159k comments, 3.98M trace spans), <code>rubun v0.4.50</code> accelerates stock <strong>Rails 8.1 + YJIT</strong> by <strong>1.45×</strong> p50 geomean (<strong>36/36 faster</strong>, <strong>1.45×</strong> less CPU). Standalone <code>roundhouse --target ruby</code> reaches <strong>3.24×</strong>, and stacking <strong><code>roundhouse + rubun</code></strong> delivers <strong>4.41×</strong> p50 geomean (<strong>4.56×</strong> less CPU, up to <strong>14.97×</strong> on heavy ERB views) — beating <code>Rails + rubun</code> by <strong>3.04×</strong> (<strong>36/36 wins</strong>) and standalone <code>roundhouse</code> by <strong>1.36×</strong> (<strong>1.43×</strong> less CPU, <strong>35/36 wins</strong>), while lifting multi-worker throughput <strong>3.18× to 3.61×</strong>.",
      abT1Kicker: "AOT Compile (v0.4.50, 8 Cores)",
      abT1Val: "85.9s / 228.7s",
      abT1Note: "Rails: 9,490 AOT (70.5%, 51.7 MB) · RH: 36,063 AOT (77.1%, 130.9 MB)",
      abT2Kicker: "Warmup (108 Reqs / 36 Routes)",
      abT2Val: "13.53s → 5.98s",
      abT2Note: "2.26× faster warmup (Rails+rubun: 9.83s · RH: 10.15s)",
      abT3Kicker: "Cluster Boot (3w×3t +YJIT)",
      abT3Val: "5.86s → 4.10s",
      abT3Note: "1.43× faster boot vs Rails (Rails+rubun: 6.40s · RH: 3.69s)",
      abT4Kicker: "Cluster RSS (post-warmup, 3w)",
      abT4Val: "1,823 → 4,690 MiB",
      abT4Note: "Rails+rubun: 1,962 MiB (+7.6%) · RH+rubun: -218 MiB vs RH (4,908 MiB)",
      aboardFootnote:
        "Official isolated GCP dataset (rubun v0.4.50): aboard is an internal Rails 8.1 application (1,054 Ruby files + 368 files across 6 bundled gems, 626 ERB views, 13.4 GB SQLite DB) benchmarked on n2-standard-8 (x86_64 Linux, server pinned to CPUs 0–3 / client to CPUs 4–7, 3 Puma workers × 3 threads, RAILS_ENV=production) comparing 4 stacks — Rails 8.1 + YJIT, Rails + rubun, roundhouse --target ruby, and roundhouse + rubun — across 3 rotated Latin-square cycles + 2 deterministic fixed-queue mirror cycles (0 errors, 36/36 HTTP 200 parity, 36/36 wins vs Rails + YJIT and Rails + rubun).",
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
      t3Note: "1.17× faster test suite startup & run",
      t4Kicker: "Peak RSS (+YJIT Tradeoff)",
      t4Val: "187.1 → 214.8 MB",
      t4Note: "+27.7 MB native runtime & AOT code overhead",
      benchFootnote:
        "Synthetic benchmark caveat: isolated Rails 8.1 + SQLite workload (bench/ci_rails_app) is not representative of complex multi-service production traffic. Peak RSS increases by +27.7 MB due to embedded native Rust runtime & compiled AOT sections.",

      // Architecture & Comparison
      archKicker: "How It Fixes It Without Breaking Ruby",
      archTitle: "Hybrid AOT + CRuby + YJIT. Zero closed-world compromises.",
      archLead:
        "Closed-world Ruby AOT compilers (like Spinel) delete the VM and reject <code>eval</code>, dynamic <code>define_method</code>, and C-extension gems. <code>rubun</code> keeps CRuby 4.0 + YJIT as the dynamic safety net and deoptimizes in microseconds whenever Ruby gets weird.",
      archModeLabel: "Interactive execution path:",
      archBtnNormal: "Normal AOT Path (Native)",
      archBtnDeopt: "Monkey-Patch Detected (Deopt!)",
      pipe1Step: "01 · Source",
      pipe1Title: "Ruby, ERB & Gems",
      pipe1Desc:
        "Reads app <code>.rb</code> files, <code>.html.erb</code> / <code>.turbo_stream.erb</code> views, and Bundler gems (skipping unsupported or unprofitable ones automatically).",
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

      compTitle: "Pure CRuby + YJIT vs. Closed-World AOT vs. rubun",
      compLead:
        "We don’t throw away CRuby’s ecosystem to get native compilation — we treat CRuby 4.0 + YJIT as the dynamic safety net.",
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
        "Inspect gem eligibility, benchmark an incremental build, or pass <code>--keep-rs ./out_rs</code> to read the generated Rust on your own machine.",
      qsTabGem: "Rails Gem",
      qsTabCli: "Standalone CLI",
      qsTabTest: "Run Tests",
      copyBtn: "Copy",
      copiedBtn: "Copied!",
      qsGemCaption:
        "Safe by default: active only in tests (<code>tests = true</code>, <code>server = false</code>, <code>yjit_in_tests = false</code>). Set <code>RUBUN_DISABLE=1</code> anytime as an instant kill switch.",
      qsCliCaption:
        "Build <code>rubun-rs</code> with Cargo, compile standalone Ruby scripts, or emit a cached Rails server binary. Pass <code>--keep-rs ./out_rs</code> to inspect every line of generated Rust.",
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
      honestBadge: "⚠ Brutally Honest Confession",
      honestTitle:
        '“We can fix everything.” — <span class="honest-accent">just don’t run this experiment in prod.</span>',
      honestIntro:
        "Full transparency before you run <code>git clone</code>: this is a proof-of-possibility built out of stubborn Rails love, not a production runtime:",
      h1Title: "1. “I know NOTHING about compilers.”",
      h1Body:
        "Zero formal compiler background. No register-allocation wizardry, no LLVM IR course, no academic rigor. Just one question: <em>if you can vibe-code an operating system in the age of agents, what happens if you vibe-code a Rails AOT compiler instead?</em>",
      h2Title: "2. 100% Vibecoded End-to-End",
      h2Body:
        "Every layer — the <code>ruby-prism</code> AST walker, Rust crate splitter, C <code>&lt;ruby.h&gt;</code> struct-offset probe, NEON/SSE2 escaping kernels, and CFUNC watchpoints — was built by steering AI coding agents.",
      h3Title: "3. Tested Only in Experimental Labs",
      h3Body:
        "Verified on <code>aboard</code> (GCP <code>n2-standard-8</code>, 36/36 HTTP 200 parity, 0 errors), our automated regression suites, and the synthetic Rails 8.1 benchmark app <code>bench/ci_rails_app</code>. Never battle-hardened under chaotic real-world production traffic or adversarial inputs.",
      h4Title: "4. Seriously: DO NOT USE IN PRODUCTION",
      h4Body:
        "Clone it, benchmark it, pass <code>--keep-rs</code> to inspect the generated Rust, laugh at edge cases, and open wild PRs. Just please don’t bet your production users on it!",
      honestCta: "Clone &amp; Explore on GitHub →",
      honestMit: "MIT Licensed · Built for curiosity &amp; the love of Rails",

      // Footer
      footerTagline: "“We can fix everything.” · 100% vibecoded experimental Rails AOT compiler · Not for production.",
      footerLicense: "MIT License",
      footerBackTop: "Back to top ↑"
    },

    "pt-BR": {
      pageTitle: "rubun — we can fix everything (inclusive a performance do Rails)",
      metaDesc:
        "Se na era dos agentes dá para vibecodar um sistema operacional inteiro, certamente “we can fix everything” inclui a performance do Rails. O rubun compila métodos Ruby, gems e views ERB inteiras para Rust nativo (-O 3) sobre CRuby 4.0 + YJIT. Experimento 100% vibecodado — não use em produção.",

      // Top Warning Strip
      warnBadge: "Experimento · Não Use em Prod",
      warnText:
        "<strong>ZERO</strong> base em compiladores — <strong>100% vibecodado</strong>, porque <em>“we can fix everything”</em> não precisa parar no SO.",
      warnLink: "Leia a confissão →",

      // Navbar
      brandBadge: "experimental",
      navThesis: "A Tese",
      navFixes: "O Que Corrigimos",
      navBench: "Benchmarks",
      navArch: "Como Funciona",
      navStart: "Testar",
      navHonest: "Não Use em Prod",
      navGitHub: "GitHub",

      // Hero
      heroEyebrow: "A Era dos Agentes · CRuby 4.0 + YJIT + Rust",
      heroDiffDel: "just the OS",
      heroDiffIns: "everything",
      heroTitle:
        '<span class="sr-only">We can fix everything. </span><span class="hero-punch-line gradient-text">Inclusive a performance do Rails.</span>',
      heroEcho:
        "cada view ERB lenta, cada pico de alocação, cada gargalo de middleware.",
      heroSubtitle:
        "Na era dos agentes, se dá para vibecodar um sistema operacional inteiro, certamente <strong>“we can fix everything”</strong> ainda deixa espaço para o Rails. O <code>rubun</code> é um compilador AOT inspirado no Bun que aplica Rust nativo <code>-O 3</code> e SIMD direto sobre o <strong>CRuby 4.0 + YJIT</strong> — mantendo 100% do Ruby dinâmico vivo.",
      ctaBench: "Ver os Números ↓",
      ctaGitHub: "Ver no GitHub →",
      ctaQuickstart: "Testar Localmente",
      heroCallout:
        "<strong>Transparência total:</strong> eu <strong>NÃO entendo NADA de compiladores</strong>. Isso é 100% vibecodado e testado apenas em laboratório. Clone, inspecione o <code>--keep-rs</code>, rode benchmarks — <strong>jamais coloque tráfego de produção nisso.</strong>",

      // Hero Receipt Card
      receiptTitle: "rubun v0.4.50 // recibo rails 8.1 + roundhouse",
      receiptDataset: "aboard · GCP n2-standard-8 · 4-way · SQLite 13.4 GB",
      receiptParity: "36/36 HTTP 200 · 36/36 mais rápidas · 0 erros",
      rStat1Label: "roundhouse + rubun vs Rails",
      rStat1Sub: "4.56× menos CPU · até 14.97× em ERB",
      rStat2Label: "vs Rails + rubun (p50, 36 rotas)",
      rStat2Sub: "3.14× menos CPU · 36/36 vitórias",
      rStat3Label: "Rails + rubun vs Rails + YJIT",
      rStat3Sub: "1.45× menos CPU · 36/36 mais rápidas",
      rStat4Label: "Vazão Mix Prod (c=12)",
      rStat4Sub: "89.3 vs 24.9 req/s · 3.61× Mix HTML",
      termHeader: "# bench/ci_rails_app (fluxo local reproduzível)",
      termCmd1: "bundle exec rubun build",
      termOut2: "✓ build frio -O 3 em 0.68s → rubun/ci_rails_app_aot.so",
      termCmd2: "touch app/models/column.rb && bundle exec rubun build",
      termOut3: "▸ cache hit (--cache-dir): rebuild de 1 arquivo em 0.03s",
      termCmd3: "RUBUN_DISABLE=1 bin/rails server",
      termOut5: "▸ kill switch instantâneo — volta ao CRuby + YJIT puro",

      // Thesis
      thesisKicker: "O Manifesto",
      thesisTitle:
        'Não abandone o Rails por velocidade. <span class="gradient-text">Corrija o Rails.</span>',
      thesisLead:
        "Pelo visto a era dos agentes significa mesmo que <em>“we can fix everything”</em> — não só desktops Linux, window managers e ajustes de SO. Não precisa abandonar o Rails nem reescrever tudo em outra linguagem para rodar rápido.",
      th1Tag: "A Desculpa Antiga",
      th1Title: "“Rails é ótimo até ficar lento — aí você reescreve.”",
      th1Desc:
        "Por vinte anos, disseram que ERB lento, excesso de alocações e peso de middlewares eram o imposto permanente pela produtividade e alegria de programar em Ruby.",
      th2Tag: "O Novo Mantra",
      th2Title: "“We can fix everything.”",
      th2Desc:
        'Se agentes permitem vibecodar um desktop Linux inteiro — corrigindo cada app que falta, cada incompatibilidade e cada detalhe (<a class="inline-ext-link" href="https://wecanfixeverything.com/" target="_blank" rel="noopener noreferrer">wecanfixeverything.com</a>) — então nada mais é intocável. Nem os gargalos mais antigos do Rails.',
      th3Tag: "De Volta ao Rails",
      th3Title: "Corrija os caminhos quentes em Rust. Mantenha o CRuby vivo.",
      th3Desc:
        "Enquanto o desktop ganha sua revolução, o <code>rubun</code> aponta exatamente essa mesma energia agêntica para a stack que nos trouxe até aqui: compilar métodos Ruby, gems e views ERB inteiras para Rust <code>-O 3</code> + SIMD direto sobre o CRuby 4.0 + YJIT — fazendo deopt instantâneo se o Ruby ficar dinâmico.",

      // What We Fixed
      fixesKicker: "O Que Corrigimos",
      fixesTitle: "Seis gargalos do Rails que nos recusamos a aceitar como “coisa do Ruby”.",
      fixesLead:
        "Cada camada do rubun ataca um custo real e perfilado de CPU ou alocação em Rails — com Rust portátil, um pequeno shim C ABI e SIMD NEON/SSE2.",
      f1FixPill: "Corrigido: Alocação de Strings e Escape no ERB",
      f1Title: "Compilador ERB AOT de Arquivo Inteiro",
      f1Desc:
        "Analisa <code>.html.erb</code> e <code>.turbo_stream.erb</code> via <code>ruby-prism</code>, fundindo blocos HTML estáticos e escaping HTML em ARM64 NEON / x86_64 SSE2 direto em buffers nativos em Rust.",
      f2FixPill: "Corrigido: AOT Brigando com o YJIT",
      f2Title: "Patching Dual-Mode Ciente do YJIT",
      f2Desc:
        "Com <code>rubun_yjit_dual</code>, o YJIT continua compilando e fazendo inline de callers YARV quentes enquanto views ERB AOT, kernels nativos e aceleradores SIMD rodam em velocidade de máquina.",
      f3FixPill: "Corrigido: “AOT Quebra Ruby Dinâmico”",
      f3Title: "Watchpoints Instantâneos de Monkey-Patch",
      f3Desc:
        "Watchpoints CFUNC nativos (<code>ModuleWatchpoint</code>, <code>SingletonWatchpoint</code>, <code>RequireWatchpoint</code>) desotimizam automaticamente os caches no instante em que alguma gem reabre uma classe ou chama <code>define_method</code>.",
      f4FixPill: "Corrigido: Imposto de Middleware, JSON e DB",
      f4Title: "Aceleradores Rails em SIMD e Nativos do SO",
      f4Desc:
        "Encoder <code>ActiveSupport::JSON</code> single-pass em NEON/SSE2, <code>FileUpdateChecker</code> via <code>kqueue</code>/<code>inotify</code>, trie compilada do roteador <code>Journey</code>, fast paths de <code>ActiveRecord</code> / <code>SQLite3</code> / <code>PostgreSQL</code>, <code>SafeBuffer</code>, <code>Rack::ETag</code> e <code>CookieStore</code>.",
      f5FixPill: "Corrigido: Rebuilds Lentos em Rust",
      f5Title: "Cache Incremental em .rlib por Conteúdo",
      f5Desc:
        "<code>--cache-dir</code> divide sua aplicação e gems em partes <code>.rlib</code> com hash de conteúdo para que editar 1 arquivo recompile em <code>0.03s</code> com paridade total de <code>-O 3</code>.",
      f6FixPill: "Corrigido: Risco de Adoção Tudo-ou-Nada",
      f6Title: "Gem Plug-and-Play & Kill Switch Instantâneo",
      f6Desc:
        "Uma linha no <code>Gemfile</code>, padrões seguros (<code>tests = true</code>, <code>server = false</code>, <code>yjit_in_tests = false</code>), relatórios JSON com <code>rubun analyze</code> e <code>RUBUN_DISABLE=1</code> para desligar na hora.",

      // Benchmarks
      benchKicker: "Provas, Não Achismo",
      benchTitle: "Medido contra CRuby 4.0.10 + YJIT — em escala real e CI reproduzível.",
      benchLead:
        "Compare <code>rubun v0.4.50 +YJIT</code> contra <code>CRuby 4.0.10 +YJIT</code> puro — e empilhado com <code>roundhouse --target ruby</code> — em três conjuntos: <strong><code>aboard</code></strong> (1.054 arquivos Ruby + 6 gems, 626 views ERB, SQLite 13.4 GB, 36 rotas — comparativo 4-way completo), <strong><code>roundhouse + rubun</code></strong> (app Rails 8.1 interno: 75 arquivos Ruby, 13 views ERB, 133 gems, 16 rotas — comparativo 6-way) e <strong><code>bench/ci_rails_app</code></strong> (app sintético reproduzível do CI).",
      dsAboardPill: "GCP Oficial · 4-Way · Paridade 36/36",
      dsViewing: "● Visualizando",
      dsInspect: "Clique para ver →",
      dsAboardSub: "Uma aplicação Rails 8.1 interna · rubun v0.4.50",
      dsAboardScope: "1.054 arquivos Ruby (+6 gems) · 626 views ERB · banco SQLite 13.4 GB · 3w×3t +YJIT",
      dsAboardC1: "4.41× combo vs Rails",
      dsAboardC2: "3.04× vs Rails+rubun",
      dsAboardC3: "1.45× rubun vs Rails",
      dsAboardC4: "3.59× Mix Prod c=12",
      dsAboardC5: "Até 14.97× ERB",
      dsComboPill: "GCP Oficial · 6-Way · Paridade 96/96",
      dsComboSub: "Uma aplicação Rails 8.1 interna · 16 rotas · rubun v0.4.50",
      dsComboScope: "75 arquivos Ruby (~9.4k LOC) · 13 views ERB · 133 gems · Ruby 4.0.10 --enable-shared",
      dsComboC1: "5.10× combo vs Rails",
      dsComboC2: "1.38×–1.39× combo vs RH",
      dsComboC3: "1.57× rubun vs Rails",
      dsComboC4: "Até 16.39× estático",
      comboTabC1: "Padrão Prod (cache=1)",
      comboTabC0: "Sem Cache (cache=0)",
      comboLegRails: "Rails 8.1 + YJIT (1.00×)",
      comboLegRubun: "Rails + rubun",
      comboLegRh: "roundhouse --target ruby",
      comboLegCombo: "roundhouse + rubun",
      comboK1Title: "roundhouse + rubun vs Rails",
      comboK2Title: "roundhouse + rubun vs só RH",
      comboK3Title: "só roundhouse vs Rails",
      comboK4Title: "só rubun (Rails) vs Rails",
      comboK1SubC1: "Média geométrica (16 rotas) · 5.23× menos CPU · até 16.39× (5.83× HTML)",
      comboK1SubC0: "Média geométrica (16 rotas) · até 6.05×",
      comboK2SubC1: "16/16 mais rápidas · 1.18×–1.85× (1.41× menos CPU)",
      comboK2SubC0: "16/16 mais rápidas · 1.15×–1.79× (1.40× menos CPU)",
      comboK3SubC1: "Média geométrica (16 rotas · cache=1)",
      comboK3SubC0: "Média geométrica (16 rotas · cache=0)",
      comboK4Sub: "16/16 mais rápidas · 1.64× menos CPU · até 1.91×",
      comboBadgeVsRh: "vs roundhouse",
      comboBadgeVsRails: "vs Rails",
      comboBadgeVsRubun: "vs Rails+rubun",
      comboSendfileTag: "Rails: X-Sendfile",
      comboNote:
        "<strong>Somando camadas AOT (zero alteração no app, <code>rubun v0.4.50</code>):</strong> o <code>rubun v0.4.50</code> acelera o <strong>Rails 8.1 + YJIT</strong> puro em <strong>1.57×</strong> na média geométrica (<strong>16/16 mais rápidas</strong>, <strong>1.64×</strong> menos CPU, até <strong>1.91×</strong> RPS / <strong>2.12×</strong> menos CPU em leituras SQLite). Somando <strong><code>roundhouse --target ruby</code> + <code>rubun</code></strong>, o combo vence o <code>roundhouse --target ruby</code> sozinho em <strong>16/16 rotas</strong> — <strong>1.38×</strong> sem cache (<strong>1.40×</strong> menos CPU) e <strong>1.39×</strong> com cache ativo (<strong>1.41×</strong> menos CPU, até <strong>1.85×</strong> na API SQL e <strong>1.73×</strong> em HTML Dinâmico) — atingindo <strong>5.10×</strong> na média geométrica (<strong>5.23×</strong> menos CPU, até <strong>16.39×</strong> estático / <strong>5.83×</strong> HTML) sobre o Rails 8.1 + YJIT puro.",
      cbT1Kicker: "Boot Rails + rubun",
      cbT1Note: "474 Ruby + 98 ERB (2.278 AOT, .so de 11.7 MB em 12.6s)",
      cbT2Kicker: "Boot roundhouse + rubun",
      cbT2Note: "+0.02s carregando 4.761 métodos AOT (.so de 12.1 MB em 16.3s)",
      cbT3Kicker: "RSS Ocioso (1w×3t)",
      cbT3Note: "+14.9 MB sobre roundhouse puro (Rails: 130.7 MB)",
      cbT4Kicker: "Paridade HTTP & Erros",
      cbT4Note: "100% paridade plain + gzip (96/96) · 0 erros em 288 rodadas",
      comboFootnote:
        "Conjunto oficial isolado em GCP (rubun v0.4.50): uma aplicação Rails 8.1 + SQLite interna (75 arquivos Ruby / ~9.4k LOC em 21 controllers, 28 services e 3 models; 13 views ERB / ~1.5k LOC; 133 gems no Bundler) medida em n2-standard-8 (Intel Xeon @ 2.80GHz, Linux x86_64, Ruby 4.0.10 --enable-shared +YJIT +jemalloc igual à imagem Docker oficial ruby:4.0.10-slim, Puma 1w/3t fixado nas CPUs 0–3, wrk -t4 -c32 fixado nas CPUs 4–7) em 3 ciclos quadrado latino rotacionados (16 rotas incluindo cookie de sessão criptografado com +/%3D). Nas 2 rotas de arquivos estáticos, o Rails sem proxy devolve X-Sendfile (0 B de corpo) enquanto o roundhouse entrega o HTML completo; nas 14 rotas dinâmicas a comparação é estritamente corpo-a-corpo (0 erros, 96/96 paridade plain + gzip).",
      dsCiPill: "App CI Reproduzível · 9 Rotas",
      dsCiSub: "App Rails 8.1 + SQLite sintético isolado",
      dsCiScope: "Linux x86_64 · Puma 1w/1t · RAILS_ENV=production · Mediana de 3 rodadas A/B",
      dsCiC1: "1.49× req/s ERB",
      dsCiC2: "rebuild 0.03s",
      dsCiC3: "1.17× Minitest",
      dsCiC4: "9/9 rotas mais rápidas",
      aboardTopDesc: "Uma aplicação Rails 8.1 interna · GCP n2-standard-8 (3w×3t) · 4-way no rubun v0.4.50 +YJIT",
      rpsSectionTitle: "Vazão Multi-Worker (3 Puma workers × 3 threads · 3 Ciclos Quadrado Latino)",
      rpsSteadyNote: "Fila fixa determinística: Prod c=6 3.18× · Prod c=12 3.16× · HTML c=6 3.50×",
      rpsBaselineLbl: "Rails+YJIT",
      rpsRubunLbl: "Rails+rubun",
      rpsRhLbl: "roundhouse",
      rpsComboLbl: "RH + rubun",
      rpsFasterWord: "mais rápido",
      rpsVsRubunLabel: "vs Rails+rubun:",
      rpsCpuLabel: "CPU/req:",
      rpsLessWord: "menos",
      rpsP95Label: "p95:",
      abK1Kicker: "roundhouse + rubun vs Rails",
      abK1Val: "4.41× mais rápido",
      abK1Note: "Média geométrica p50 (36 rotas) · 4.56× menos CPU · até 14.97×",
      abK2Kicker: "vs Rails + rubun (36/36)",
      abK2Val: "3.04× mais rápido",
      abK2Note: "36/36 vitórias · 3.14× menos CPU · 1.36× vs roundhouse",
      abK3Kicker: "Rails + rubun vs Rails",
      abK3Val: "1.45× mais rápido",
      abK3Note: "36/36 mais rápidas · 1.45× menos CPU · até 2.18×",
      abK4Kicker: "Paridade HTTP 200 & Erros",
      abK4Val: "36 / 36 OK",
      abK4Note: "0 erros em 3 ciclos quadrado latino + 2 ciclos fila fixa",
      abRouteSingular: "rota",
      abRoutePlural: "rotas",
      abBestP50Lbl: "Pico:",
      abSummaryTitle: "Todas as Rotas (Média geométrica p50 · 36 rotas)",
      abSummaryP50: "Combo vs Rails: 4.41× (CPU 4.56×)",
      abSummaryNonDb: "vs Rails+rubun: 3.04× (36/36)",
      abSummaryBest: "Melhor rota: 14.97× mais rápida",
      aboardAmdahl:
        "<strong>Empilhando AOT em banco SQLite de 13.4 GB (<code>rubun v0.4.50</code>):</strong> Em uma base SQLite real em escala de produção (13.4 GB, 205 boards, 18.4k cards, 159k comentários, 3.98M spans), o <code>rubun v0.4.50</code> acelera o <strong>Rails 8.1 + YJIT</strong> puro em <strong>1.45×</strong> no p50 (<strong>36/36 mais rápidas</strong>, <strong>1.45×</strong> menos CPU). O <code>roundhouse --target ruby</code> sozinho atinge <strong>3.24×</strong>, e somando <strong><code>roundhouse + rubun</code></strong> chegamos a <strong>4.41×</strong> no p50 (<strong>4.56×</strong> menos CPU, até <strong>14.97×</strong> em views ERB pesadas) — vencendo <code>Rails + rubun</code> em <strong>3.04×</strong> (<strong>36/36 vitórias</strong>) e <code>roundhouse</code> sozinho em <strong>1.36×</strong> (<strong>1.43×</strong> menos CPU, <strong>35/36 vitórias</strong>), com vazão multi-worker de <strong>3.18× a 3.61×</strong>.",
      abT1Kicker: "Compilação AOT (v0.4.50, 8 Cores)",
      abT1Val: "85.9s / 228.7s",
      abT1Note: "Rails: 9.490 AOT (70.5%, 51.7 MB) · RH: 36.063 AOT (77.1%, 130.9 MB)",
      abT2Kicker: "Warmup (108 Reqs / 36 Rotas)",
      abT2Val: "13.53s → 5.98s",
      abT2Note: "2.26× mais rápido no aquecimento (Rails+rubun: 9.83s · RH: 10.15s)",
      abT3Kicker: "Boot Cluster (3w×3t +YJIT)",
      abT3Val: "5.86s → 4.10s",
      abT3Note: "1.43× mais rápido que Rails (Rails+rubun: 6.40s · RH: 3.69s)",
      abT4Kicker: "RSS Cluster (pós-warmup, 3w)",
      abT4Val: "1,823 → 4,690 MiB",
      abT4Note: "Rails+rubun: 1,962 MiB (+7.6%) · RH+rubun: -218 MiB vs RH (4,908 MiB)",
      aboardFootnote:
        "Conjunto oficial isolado em GCP (rubun v0.4.50): aboard é uma aplicação Rails 8.1 interna (1.054 arquivos Ruby + 368 arquivos em 6 gems, 626 views ERB, banco SQLite de 13.4 GB) medida em n2-standard-8 (Linux x86_64, servidor fixado nas CPUs 0–3 / cliente nas CPUs 4–7, 3 Puma workers × 3 threads, RAILS_ENV=production) comparando 4 stacks — Rails 8.1 + YJIT, Rails + rubun, roundhouse --target ruby e roundhouse + rubun — em 3 ciclos quadrado latino rotacionados + 2 ciclos espelho de fila fixa determinística (0 erros, paridade HTTP 200 36/36, 36/36 vitórias contra Rails + YJIT e Rails + rubun).",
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
      t3Note: "1.17× mais rápida do boot ao fim",
      t4Kicker: "Pico de RSS (Tradeoff +YJIT)",
      t4Val: "187.1 → 214.8 MB",
      t4Note: "+27.7 MB de overhead do runtime nativo e código AOT",
      benchFootnote:
        "Ressalva do benchmark sintético: a carga isolada de Rails 8.1 + SQLite (bench/ci_rails_app) não representa tráfego complexo de produção. O pico de RSS sobe +27.7 MB por causa do runtime Rust embutido e seções AOT compiladas.",

      // Architecture & Comparison
      archKicker: "Como Corrige Sem Quebrar o Ruby",
      archTitle: "AOT Híbrido + CRuby + YJIT. Sem abrir mão do Ruby dinâmico.",
      archLead:
        "Compiladores AOT de mundo fechado (como o Spinel) removem a VM e rejeitam <code>eval</code>, <code>define_method</code> dinâmico e gems com extensão em C. O <code>rubun</code> mantém o CRuby 4.0 + YJIT como rede de segurança dinâmica e faz deopt em microssegundos sempre que o Ruby sai do roteiro.",
      archModeLabel: "Fluxo interativo de execução:",
      archBtnNormal: "Caminho AOT Normal (Nativo)",
      archBtnDeopt: "Monkey-Patch Detectado (Deopt!)",
      pipe1Step: "01 · Origem",
      pipe1Title: "Ruby, ERB & Gems",
      pipe1Desc:
        "Lê arquivos <code>.rb</code> da aplicação, views <code>.html.erb</code> / <code>.turbo_stream.erb</code> e gems do Bundler (pulando arquivos incompatíveis ou sem ganho automaticamente).",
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

      compTitle: "CRuby + YJIT Puro vs. AOT Mundo Fechado vs. rubun",
      compLead:
        "Em vez de descartar o ecossistema do CRuby para ter compilação nativa, tratamos o CRuby 4.0 + YJIT como a rede de segurança dinâmica.",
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
      cRow3Cruby: '<span class="cell-pill pill-green">Compatibilidade Total</span><br>Funciona de imediato, sem ajustes',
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
      cRow6Cruby: '<span class="cell-pill pill-green">Provado em Produção</span><br>Roda Rails em produção no mundo todo',
      cRow6Spinel: '<span class="cell-pill pill-amber">Experimental</span><br>Pesquisa / alvos restritos',
      cRow6Rubun: '<span class="cell-pill pill-red">NÃO USE EM PRODUÇÃO</span><br>Apenas experimento de laboratório 100% vibecodado',

      // Quickstart
      qsKicker: "Teste Localmente (Apenas Lab / Testes)",
      qsTitle: "Uma linha no Gemfile ou CLI standalone.",
      qsLead:
        "Inspecione a elegibilidade das suas gems, teste um build incremental ou passe <code>--keep-rs ./out_rs</code> para ler o Rust gerado na sua máquina.",
      qsTabGem: "Gem Rails",
      qsTabCli: "CLI Standalone",
      qsTabTest: "Rodar Testes",
      copyBtn: "Copiar",
      copiedBtn: "Copiado!",
      qsGemCaption:
        "Seguro por padrão: ativo apenas nos testes (<code>tests = true</code>, <code>server = false</code>, <code>yjit_in_tests = false</code>). Use <code>RUBUN_DISABLE=1</code> a qualquer hora como kill switch instantâneo.",
      qsCliCaption:
        "Compile o <code>rubun-rs</code> com Cargo, compile scripts Ruby isolados ou gere um binário Rails com cache incremental. Passe <code>--keep-rs ./out_rs</code> para ler cada linha do Rust gerado.",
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
      honestBadge: "⚠ Confissão Brutalmente Honesta",
      honestTitle:
        '“We can fix everything.” — <span class="honest-accent">só não coloque este experimento em produção.</span>',
      honestIntro:
        "Transparência total antes mesmo de rodar <code>git clone</code>: isto é uma prova de possibilidade movida a teimosia e amor pelo Rails, não um runtime de produção:",
      h1Title: "1. “Eu não entendo NADA de compiladores.”",
      h1Body:
        "Zero formação formal em compiladores. Nenhuma magia de alocação de registradores, zero curso de LLVM IR, zero rigor acadêmico. Só uma pergunta: <em>se na era dos agentes dá para vibecodar um sistema operacional, o que acontece se você vibecodar um compilador AOT para Rails?</em>",
      h2Title: "2. 100% Vibecodado de Ponta a Ponta",
      h2Body:
        "Cada camada — o walker de AST <code>ruby-prism</code>, divisor de crates Rust, probe C de offsets de struct do <code>&lt;ruby.h&gt;</code>, kernels de escape em NEON/SSE2 e watchpoints CFUNC — foi construída guiando agentes de IA.",
      h3Title: "3. Testado Apenas em Laboratório",
      h3Body:
        "Verificado no <code>aboard</code> (GCP <code>n2-standard-8</code>, paridade HTTP 200 36/36, 0 erros), nas nossas suítes automatizadas e no app Rails 8.1 sintético <code>bench/ci_rails_app</code>. Nunca enfrentou tráfego caótico de produção real ou entradas hostis.",
      h4Title: "4. Sério: NÃO USE EM PRODUÇÃO",
      h4Body:
        "Clone o repositório, rode benchmarks, passe <code>--keep-rs</code> para estudar o Rust gerado, ria dos casos extremos e mande PRs malucos. Só não coloque seus usuários de produção nisso!",
      honestCta: "Clonar e Explorar no GitHub →",
      honestMit: "Licença MIT · Feito por curiosidade e amor ao Rails",

      // Footer
      footerTagline: "“We can fix everything.” · Compilador AOT experimental 100% vibecodado para Rails · Não use em produção.",
      footerLicense: "Licença MIT",
      footerBackTop: "Voltar ao topo ↑"
    }
  };

  let currentLang = "en";
  let currentDataset = "aboard";
  let currentComboMode = "c1";
  let currentBenchFilter = "all";
  let currentArchMode = "normal";
  let currentTab = "gem";
  let copyTimer = null;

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

    document.querySelectorAll(".lang-btn").forEach((btn) => {
      const active = btn.getAttribute("data-lang") === currentLang;
      btn.classList.toggle("is-active", active);
      btn.setAttribute("aria-pressed", active ? "true" : "false");
    });

    document.querySelectorAll(".copy-btn").forEach((btn) => {
      const label = btn.querySelector(".copy-label");
      if (label) {
        label.textContent = btn.classList.contains("is-copied") ? t("copiedBtn") : t("copyBtn");
      }
    });

    renderArchStatus();
    renderDatasetSwitcher();
    renderAboardRps();
    renderAboardBenchmarks();
    renderComboBenchmarks();
    renderBenchmarks();
  }

  function renderComboBenchmarks() {
    const kpisEl = document.getElementById("combo-kpis");
    const rowsEl = document.getElementById("combo-rows");
    if (!kpisEl || !rowsEl) return;

    const isC1 = currentComboMode === "c1";
    const gmCombo = isC1 ? "5.10×" : "4.09×";
    const gmVsRh = isC1 ? "1.39×" : "1.38×";
    const gmRh = isC1 ? "3.66×" : "2.95×";

    kpisEl.innerHTML = `
      <div class="aboard-kpi">
        <div class="aboard-kpi-kicker">${t("comboK1Title")}</div>
        <div class="aboard-kpi-val tabular">${gmCombo} ${t("rpsFasterWord")}</div>
        <div class="aboard-kpi-note tabular">${t(isC1 ? "comboK1SubC1" : "comboK1SubC0")}</div>
      </div>
      <div class="aboard-kpi">
        <div class="aboard-kpi-kicker">${t("comboK2Title")}</div>
        <div class="aboard-kpi-val tabular">${gmVsRh} ${t("rpsFasterWord")}</div>
        <div class="aboard-kpi-note tabular">${t(isC1 ? "comboK2SubC1" : "comboK2SubC0")}</div>
      </div>
      <div class="aboard-kpi">
        <div class="aboard-kpi-kicker">${t("comboK3Title")}</div>
        <div class="aboard-kpi-val tabular">${gmRh} ${t("rpsFasterWord")}</div>
        <div class="aboard-kpi-note tabular">${t(isC1 ? "comboK3SubC1" : "comboK3SubC0")}</div>
      </div>
      <div class="aboard-kpi">
        <div class="aboard-kpi-kicker">${t("comboK4Title")}</div>
        <div class="aboard-kpi-val tabular">1.57× ${t("rpsFasterWord")}</div>
        <div class="aboard-kpi-note tabular">${t("comboK4Sub")}</div>
      </div>
    `;

    rowsEl.innerHTML = COMBO_ROUTES.map((row) => {
      const rName = row.name[currentLang] || row.name.en;
      const rhVal = isC1 ? row.rhC1VsRails : row.rhC0VsRails;
      const cbVal = isC1 ? row.comboC1VsRails : row.comboC0VsRails;
      const vsRh = isC1 ? row.comboC1VsRh : row.comboC0VsRh;
      const maxVal = Math.max(1.0, row.rubunVsRails, rhVal, cbVal);
      const wRails = Math.max(6, (1.0 / maxVal) * 96);
      const wRubun = Math.max(8, (row.rubunVsRails / maxVal) * 96);
      const wRh = Math.max(10, (rhVal / maxVal) * 96);
      const wCb = Math.max(12, (cbVal / maxVal) * 96);
      const sfPill = row.xSendfile
        ? `<span class="sqlite-pill tabular">${t("comboSendfileTag")}</span>`
        : "";

      return `
        <div class="bench-row">
          <div class="bench-row-head">
            <div class="bench-route-wrap">
              <span class="bench-route">${rName}</span>
              <span class="bench-route-desc tabular">HTTP ${row.status}</span>
            </div>
            <div class="bench-badges" style="flex-wrap:wrap;">
              ${sfPill}
              <span class="peak-badge tabular">${cbVal.toFixed(2)}× ${t("comboBadgeVsRails")}</span>
              <span class="speedup-badge tabular">${vsRh.toFixed(2)}× ${t("comboBadgeVsRh")}</span>
            </div>
          </div>
          <div class="bench-bars">
            <div class="bar-track-row">
              <span class="bar-label">Rails + YJIT</span>
              <div class="bar-track"><div class="bar-fill cruby" style="width: ${wRails.toFixed(1)}%"></div></div>
              <span class="bar-val tabular">1.00×</span>
            </div>
            <div class="bar-track-row">
              <span class="bar-label is-rubun">Rails + rubun</span>
              <div class="bar-track"><div class="bar-fill rubun" style="width: ${wRubun.toFixed(1)}%"></div></div>
              <span class="bar-val is-rubun tabular">${row.rubunVsRails.toFixed(2)}×</span>
            </div>
            <div class="bar-track-row">
              <span class="bar-label is-rh">roundhouse</span>
              <div class="bar-track"><div class="bar-fill rh" style="width: ${wRh.toFixed(1)}%"></div></div>
              <span class="bar-val is-rh tabular">${rhVal.toFixed(2)}×</span>
            </div>
            <div class="bar-track-row">
              <span class="bar-label is-combo">roundhouse + rubun</span>
              <div class="bar-track"><div class="bar-fill combo" style="width: ${wCb.toFixed(1)}%"></div></div>
              <span class="bar-val is-combo tabular">${cbVal.toFixed(2)}×</span>
            </div>
          </div>
        </div>
      `;
    }).join("");
  }

  function renderAboardRps() {
    const grid = document.getElementById("aboard-rps-grid");
    if (!grid) return;

    grid.innerHTML = ABOARD_RPS_MIXES.map((mix) => {
      const mixName = mix.name[currentLang] || mix.name.en;
      const maxVal = Math.max(1.0, mix.rubunMult, mix.rhMult, mix.comboMult);
      const wRails = Math.max(8, (1.0 / maxVal) * 96);
      const wRubun = Math.max(10, (mix.rubunMult / maxVal) * 96);
      const wRh = Math.max(12, (mix.rhMult / maxVal) * 96);
      const wCombo = Math.max(14, (mix.comboMult / maxVal) * 96);

      return `
        <div class="rps-card">
          <div class="rps-card-top">
            <span class="rps-mix-name">${mixName}</span>
            <span class="speedup-badge tabular">${mix.comboMult.toFixed(2)}× ${t("rpsFasterWord")}</span>
          </div>
          <div class="rps-bars">
            <div class="rps-bar-row">
              <span class="rps-bar-label">${t("rpsBaselineLbl")}</span>
              <div class="bar-track">
                <div class="bar-fill cruby" style="width: ${wRails.toFixed(1)}%"></div>
              </div>
              <span class="rps-bar-val tabular">1.00×</span>
            </div>
            <div class="rps-bar-row">
              <span class="rps-bar-label is-rubun">${t("rpsRubunLbl")}</span>
              <div class="bar-track">
                <div class="bar-fill rubun" style="width: ${wRubun.toFixed(1)}%"></div>
              </div>
              <span class="rps-bar-val is-rubun tabular">${mix.rubunMult.toFixed(2)}×</span>
            </div>
            <div class="rps-bar-row">
              <span class="rps-bar-label is-rh">${t("rpsRhLbl")}</span>
              <div class="bar-track">
                <div class="bar-fill rh" style="width: ${wRh.toFixed(1)}%"></div>
              </div>
              <span class="rps-bar-val is-rh tabular">${mix.rhMult.toFixed(2)}×</span>
            </div>
            <div class="rps-bar-row">
              <span class="rps-bar-label is-combo">${t("rpsComboLbl")}</span>
              <div class="bar-track">
                <div class="bar-fill combo" style="width: ${wCombo.toFixed(1)}%"></div>
              </div>
              <span class="rps-bar-val is-combo tabular">${mix.comboMult.toFixed(2)}×</span>
            </div>
          </div>
          <div class="rps-sub-metrics tabular">
            <span>${t("rpsVsRubunLabel")} <strong class="rps-sub-chip">${mix.vsRubun}</strong></span>
            <span>${t("rpsCpuLabel")} <strong class="rps-sub-chip">${mix.cpuSpeedup} ${t("rpsLessWord")}</strong></span>
            <span>${t("rpsP95Label")} <strong class="rps-sub-chip">${mix.p95Speedup}</strong></span>
          </div>
        </div>
      `;
    }).join("");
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
    const summaryEl = document.getElementById("aboard-summary");
    if (!container) return;

    const html = ABOARD_CATEGORIES.map((cat) => {
      const catName = cat.name[currentLang] || cat.name.en;
      const routeWord = cat.routes === 1 ? t("abRouteSingular") : t("abRoutePlural");
      const maxVal = Math.max(1.0, cat.rubunVsRails, cat.rhVsRails, cat.comboVsRails);
      const wRails = Math.max(8, (1.0 / maxVal) * 96);
      const wRubun = Math.max(10, (cat.rubunVsRails / maxVal) * 96);
      const wRh = Math.max(12, (cat.rhVsRails / maxVal) * 96);
      const wCombo = Math.max(14, (cat.comboVsRails / maxVal) * 96);

      return `
        <div class="bench-row">
          <div class="bench-row-head">
            <div class="bench-route-wrap">
              <span class="bench-route">${catName}</span>
              <span class="bench-route-desc tabular">(${cat.routes} ${routeWord})</span>
            </div>
            <div class="bench-badges" style="flex-wrap:wrap;">
              <span class="sqlite-pill tabular">${t("abBestP50Lbl")} ${cat.bestStr}</span>
              <span class="peak-badge tabular">${cat.comboVsRubun.toFixed(2)}× ${t("comboBadgeVsRubun")}</span>
              <span class="speedup-badge tabular">${cat.comboVsRails.toFixed(2)}× ${t("comboBadgeVsRails")}</span>
            </div>
          </div>
          <div class="bench-bars">
            <div class="bar-track-row">
              <span class="bar-label">Rails + YJIT</span>
              <div class="bar-track"><div class="bar-fill cruby" style="width: ${wRails.toFixed(1)}%"></div></div>
              <span class="bar-val tabular">1.00×</span>
            </div>
            <div class="bar-track-row">
              <span class="bar-label is-rubun">Rails + rubun</span>
              <div class="bar-track"><div class="bar-fill rubun" style="width: ${wRubun.toFixed(1)}%"></div></div>
              <span class="bar-val is-rubun tabular">${cat.rubunVsRails.toFixed(2)}×</span>
            </div>
            <div class="bar-track-row">
              <span class="bar-label is-rh">roundhouse</span>
              <div class="bar-track"><div class="bar-fill rh" style="width: ${wRh.toFixed(1)}%"></div></div>
              <span class="bar-val is-rh tabular">${cat.rhVsRails.toFixed(2)}×</span>
            </div>
            <div class="bar-track-row">
              <span class="bar-label is-combo">roundhouse + rubun</span>
              <div class="bar-track"><div class="bar-fill combo" style="width: ${wCombo.toFixed(1)}%"></div></div>
              <span class="bar-val is-combo tabular">${cat.comboVsRails.toFixed(2)}×</span>
            </div>
          </div>
        </div>
      `;
    }).join("");

    container.innerHTML = html;

    if (summaryEl) {
      summaryEl.innerHTML = `
        <span class="bench-route">${t("abSummaryTitle")}</span>
        <div class="aboard-summary-metrics tabular">
          <span>${t("abSummaryP50")}</span>
          <span class="speedup-badge">${t("abSummaryNonDb")}</span>
          <span class="peak-badge">${t("abSummaryBest")}</span>
        </div>
      `;
    }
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
      btnNormal.setAttribute("aria-pressed", !isDeopt ? "true" : "false");
      btnDeopt.classList.toggle("is-active", isDeopt);
      btnDeopt.setAttribute("aria-pressed", isDeopt ? "true" : "false");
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
                <span class="speedup-badge tabular">${item.mult} ${t("rpsFasterWord")}</span>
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

  function resetCopyButtonState() {
    if (copyTimer) {
      clearTimeout(copyTimer);
      copyTimer = null;
    }
    document.querySelectorAll(".copy-btn").forEach((btn) => {
      btn.classList.remove("is-copied");
      const label = btn.querySelector(".copy-label");
      if (label) label.textContent = t("copyBtn");
    });
  }

  function setupInteractions() {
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

    document.querySelectorAll("[data-bench-dataset]").forEach((card) => {
      card.addEventListener("click", () => {
        const nextDataset = card.getAttribute("data-bench-dataset");
        if (nextDataset && nextDataset !== currentDataset) {
          currentDataset = nextDataset;
          renderDatasetSwitcher();
        }
      });
    });

    document.querySelectorAll("[data-combo-mode]").forEach((btn) => {
      btn.addEventListener("click", () => {
        currentComboMode = btn.getAttribute("data-combo-mode") || "c1";
        document.querySelectorAll("[data-combo-mode]").forEach((other) => {
          const active = other === btn;
          other.classList.toggle("is-active", active);
          other.setAttribute("aria-pressed", active ? "true" : "false");
        });
        renderComboBenchmarks();
      });
    });

    document.querySelectorAll("[data-bench-filter]").forEach((btn) => {
      btn.addEventListener("click", () => {
        currentBenchFilter = btn.getAttribute("data-bench-filter") || "all";
        document.querySelectorAll("[data-bench-filter]").forEach((other) => {
          const active = other === btn;
          other.classList.toggle("is-active", active);
          other.setAttribute("aria-pressed", active ? "true" : "false");
        });
        renderBenchmarks();
      });
    });

    document.querySelectorAll("[data-code-tab]").forEach((tab) => {
      tab.addEventListener("click", () => {
        currentTab = tab.getAttribute("data-code-tab") || "gem";
        document.querySelectorAll("[data-code-tab]").forEach((other) => {
          const active = other === tab;
          other.classList.toggle("is-active", active);
          other.setAttribute("aria-selected", active ? "true" : "false");
        });
        document.querySelectorAll(".code-pane").forEach((pane) => {
          pane.classList.toggle("is-active", pane.getAttribute("data-code-pane") === currentTab);
        });
        resetCopyButtonState();
      });
    });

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
          if (copyTimer) clearTimeout(copyTimer);
          btn.classList.add("is-copied");
          const label = btn.querySelector(".copy-label");
          if (label) label.textContent = t("copiedBtn");
          copyTimer = setTimeout(() => {
            btn.classList.remove("is-copied");
            if (label) label.textContent = t("copyBtn");
            copyTimer = null;
          }, 1800);
        } catch (_) {}
      });
    });
  }

  document.addEventListener("DOMContentLoaded", () => {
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
