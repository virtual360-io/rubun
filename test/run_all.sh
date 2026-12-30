#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
export RBENV_VERSION="${RBENV_VERSION:-4.0.10}"

echo "=== [1/5] Rust compiler & runtime unit tests (cargo test) ==="
(cd "$ROOT/rust" && cargo test)

echo ""
echo "=== [2/5] Core AOT compiler & runtime regression suite (test/run_tests.rb) ==="
ruby "$ROOT/test/run_tests.rb" --rs

echo ""
echo "=== [3/5] Rails runtime & SIMD accelerators regression suite (test/run_rails_rt_tests.rb) ==="
ruby "$ROOT/test/run_rails_rt_tests.rb"

echo ""
echo "=== [4/6] Rails HTTP/Middleware/ActiveRecord accelerators suite (test/run_rails_accel_tests.rb) ==="
ruby "$ROOT/test/run_rails_accel_tests.rb"

echo ""
echo "=== [5/6] Wave 3+ Rails & multi-DB accelerators suite (test/run_wave3_accel_tests.rb) ==="
ruby "$ROOT/test/run_wave3_accel_tests.rb"

echo ""
echo "=== [6/7] Rubun Rails gem & Railtie integration suite (test/run_gem_tests.rb) ==="
ruby "$ROOT/test/run_gem_tests.rb"

echo ""
echo "=== [7/8] Type hints, ActiveRecord IC & zero-Hash ERB suite (test/run_type_hints_tests.rb) ==="
ruby "$ROOT/test/run_type_hints_tests.rb"

echo ""
echo "=== [8/9] Wave 17-19 runtime & crypto/router fastpaths suite (test/run_wave17_tests.rb) ==="
ruby "$ROOT/test/run_wave17_tests.rb"

echo ""
echo "=== [9/10] Wave 30 Puma/Rack/HTTP/Runtime fastpaths suite (test/run_wave30_tests.rb) ==="
ruby "$ROOT/test/run_wave30_tests.rb"

echo ""
echo "=== [10/11] Waves 32-36 Runtime, Direct SQLite & AOT Compiler suite (test/run_wave32_tests.rb) ==="
ruby "$ROOT/test/run_wave32_tests.rb"

echo ""
echo "=== [11/12] Wave 59 Security, Concurrency & GC.compact suite (test/run_security_thread_safety_tests.rb) ==="
ruby "$ROOT/test/run_security_thread_safety_tests.rb"

echo ""
echo "=== [12/13] Wave 83 Puma Wire, Static File, MIME, Unicode & Router suite (test/run_wave83_tests.rb) ==="
ruby "$ROOT/test/run_wave83_tests.rb"

echo ""
echo "=== [13/13] Wave 84 Compiled Puma AOT & Native Engine suite (test/run_puma_aot_tests.rb) ==="
ruby "$ROOT/test/run_puma_aot_tests.rb"

echo ""
echo "ALL RUBUN REGRESSION SUITES PASSED!"
