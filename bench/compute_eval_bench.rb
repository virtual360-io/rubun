# frozen_string_literal: true

# Standalone AOT + runtime `eval` benchmark (Spinel rejects `eval`; rubun compiles
# static compute to native ARM64 and falls back cleanly to CRuby YARV for `eval`!).

class BenchKernel
  def self.fib(n)
    return n if n < 2
    fib(n - 1) + fib(n - 2)
  end

  def self.sum_squares(n)
    acc = 0
    i = 1
    while i <= n
      acc += i * i
      i += 1
    end
    acc
  end

  def self.multiplier
    3
  end
end

t0 = Process.clock_gettime(Process::CLOCK_MONOTONIC)
f = BenchKernel.fib(34)
s = BenchKernel.sum_squares(2_000_000)
before_eval = BenchKernel.multiplier * 10
# Dynamic eval + runtime monkey-patching of an AOT-compiled method!
eval_val = eval("6 * 7")
eval("def BenchKernel.multiplier; 9; end")
after_eval = BenchKernel.multiplier * 10
t1 = Process.clock_gettime(Process::CLOCK_MONOTONIC)

yjit = defined?(RubyVM::YJIT) && RubyVM::YJIT.enabled?
raise "fib mismatch" unless f == 5_702_887
raise "sum mismatch" unless s == 2_666_668_666_667_000_000
raise "eval mismatch" unless eval_val == 42 && before_eval == 30 && after_eval == 90
printf "OK yjit=%s fib(34)=%d sum_sq=%d eval=%d deopt=%d->%d elapsed=%.4fs\n",
  yjit, f, s, eval_val, before_eval, after_eval, (t1 - t0)
