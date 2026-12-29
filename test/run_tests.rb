#!/usr/bin/env ruby
# frozen_string_literal: true

require "open3"
require "tmpdir"
require "fileutils"

# Supports testing either the Rust+C compiler (default when built) or the C compiler:
#   RBENV_VERSION=4.0.6 ruby test/run_tests.rb            # auto (rubun-rs if built, else bin/rubun)
#   RBENV_VERSION=4.0.6 ruby test/run_tests.rb --c        # force C compiler (bin/rubun)
#   RBENV_VERSION=4.0.6 ruby test/run_tests.rb --rs       # force Rust+C compiler (rubun-rs)
#   RUBUN_BIN=/path/to/rubun-rs ruby test/run_tests.rb
RUBUN_C_BIN  = File.expand_path("../bin/rubun", __dir__)
RUBUN_RS_BIN = File.expand_path("../rust/target/release/rubun-rs", __dir__)

USE_C  = ARGV.include?("--c")
USE_RS = ARGV.include?("--rs")

COMPILER_CMD =
  if ENV["RUBUN_BIN"] && !ENV["RUBUN_BIN"].empty?
    b = ENV["RUBUN_BIN"]
    b.end_with?(".rb") || File.basename(b) == "rubun" ? ["ruby", b] : [b]
  elsif USE_C
    ["ruby", RUBUN_C_BIN]
  elsif USE_RS || File.executable?(RUBUN_RS_BIN)
    [RUBUN_RS_BIN]
  else
    ["ruby", RUBUN_C_BIN]
  end

IS_RS = COMPILER_CMD.last.include?("rubun-rs")
RUBY_BIN = ENV["RUBY"] || "ruby"
ENV["RBENV_VERSION"] ||= "4.0.6"

puts "=== rubun Core & Regression Test Suite (compiler: #{COMPILER_CMD.join(' ')}) ==="

TESTS = {
  "native_hash_pair_block_semantics" => <<~'RUBY',
    def record_pairs(items, seen)
      items.each { |key, value| seen << [key, value] }
    end
    def stop_early(items)
      items.each_pair do |key, value|
        next if key == :skip
        break value
      end
    end
    def remove_and_update(items)
      items.each { |key, value| items.delete(key) if value == 1 }
    end
    def insert_during_iteration(items)
      items.each { |key, value| items[:added] = value }
    end
    class PairOverride < Hash
      def each
        yield [:custom, 7]
        :override
      end
    end
    items = {[:tuple] => [1,2], x: nil}
    seen = []
    raise unless record_pairs(items, seen).equal?(items) && seen == [[[:tuple], [1,2]], [:x, nil]]
    raise unless stop_early({skip: 0, wanted: 3, last: 4}) == 3
    raise unless remove_and_update({x: 1, y: 2}) == {y: 2}
    begin
      insert_during_iteration({x: 0})
      raise "insertion succeeded"
    rescue RuntimeError => e
      raise unless e.message.include?("new key")
    end
    seen.clear
    raise unless record_pairs(PairOverride.new, seen) == :override && seen == [[:custom, 7]]
    compacted = {after: 9}
    GC.verify_compaction_references(expand_heap: true, toward: :empty)
    seen.clear
    raise unless record_pairs(compacted, seen).equal?(compacted) && seen == [[:after, 9]]
    puts :ok
  RUBY
  "each_with_object_operand_and_block_semantics" => <<~'RUBY',
    def collect_into(items, make)
      items&.each_with_object(make.call) { |item, memo| memo << item }
    end
    def first_matching(items, memo)
      items.each_with_object(memo) do |item, target|
        next if item < 2
        break item if item == 4
        target << item
      end
    end
    def numbered(items)
      items.each_with_object([]) { _2 << _1 }
    end
    def single(items, seen)
      items.each_with_object(false) { |item| seen << item }
    end
    def update_items(items, target)
      items.each_with_object(target) do |item, memo|
        items << 3 if item == 1
        memo << item
        memo = nil
      end
    end
    calls = 0
    memo = []
    make = -> { calls += 1; memo }
    raise unless collect_into(nil, make).nil? && calls.zero?
    raise unless collect_into([1, 2], make).equal?(memo) && memo == [1, 2] && calls == 1
    raise unless collect_into([], make).equal?(memo) && calls == 2
    result = []
    raise unless first_matching([1, 2, 3, 4, 5], result) == 4 && result == [2, 3]
    raise unless numbered({a: 1, b: 2}) == [[:a, 1], [:b, 2]]
    seen = []
    raise unless single([[1, 2]], seen) == false && seen == [[1, 2]]
    raise unless update_items([1, 2], []) == [1, 2, 3]
    class CustomAccumulatorArray < Array
      def each_with_object(memo)
        yield(:changed, memo)
        :custom
      end
    end
    raise unless collect_into(CustomAccumulatorArray.new, make) == :custom && memo.last == :changed && calls == 3
    puts :ok
  RUBY
  "left_to_right_local_reads" => <<~'RUBY',
    def mapping(x)
      {x => x, next: (x = :new)}
    end
    def with_splat(x)
      {x => (x = :new), **{next: x}}
    end
    def single_pair(x)
      {x => (x = :new)}
    end
    def gather(first, second)
      [first, second]
    end
    def from_arguments(x)
      gather(x, (x = :new))
    end
    def from_receiver(x)
      x.include?(x = 42)
    end
    def from_block(x)
      update = -> { x = :new }
      gather(x, update.call)
    end
    raise unless mapping(:old) == {old: :old, next: :new}
    raise unless with_splat(:old) == {old: :new, next: :new}
    raise unless single_pair(:old) == {old: :new}
    raise unless from_arguments(:old) == [:old, :new]
    raise unless from_receiver([42])
    raise unless from_block(:old) == [:old, :new]
    puts :ok
  RUBY
  "array_membership_and_interpolation" => <<~'RUBY',
    def members(first, other)
      [first, (first = other)].include?(other)
    end
    def pair(first, other)
      [first, (first = other)]
    end
    def text(name, n)
      "π#{name}/#{n}"
    end
    def binary(value)
      "#{value}"
    end
    def join_parts(a, b)
      "#{a}#{b}"
    end
    def mutate_during_interpolation(s)
      "pre#{s}#{s.replace('X')}post"
    end
    def observe(values)
      [values.shift, values.shift].include?(values.shift)
    end
    raise unless pair(:old, :new) == [:old, :new]
    raise unless members(:old, :new)
    inputs = [:a, :b, :b, :tail]
    raise unless observe(inputs) && inputs == [:tail]
    a = text("hello", -8)
    a << "!"
    raise unless a == "πhello/-8!" && text("hello", -8) == "πhello/-8"
    raw = binary("\xff".b)
    raise unless raw.bytes == [255] && raw.encoding == Encoding::BINARY
    raise unless mutate_during_interpolation(+"abc") == "preXXpost"
    expected_num_enc = RUBY_VERSION >= "4.1" ? Encoding::UTF_8 : Encoding::US_ASCII
    expected_bin_ascii_enc = RUBY_VERSION >= "4.1" ? Encoding::UTF_8 : Encoding::BINARY
    raise unless join_parts(12, 34).encoding == expected_num_enc
    raise unless join_parts("a".b, "b".b).encoding == expected_bin_ascii_enc
    raise unless join_parts("a".b, "\xff".b).encoding == Encoding::BINARY
    begin
      join_parts(3, "x".encode("UTF-16LE"))
      raise "incompatible encodings accepted"
    rescue Encoding::CompatibilityError
    end
    Array.class_eval("private :include?")
    raise unless members(:old, :new)
    def ordinary_include?(array)
      array.include?(:new)
    end
    begin
      ordinary_include?([:new])
      raise "private include? called by an ordinary send"
    rescue NoMethodError
    end
    Array.class_eval("public :include?; def include?(arg); self << arg; self; end")
    x = members(:old, :new)
    raise unless x == [:old, :new, :new]
    x.clear
    GC.verify_compaction_references(expand_heap: true, toward: :empty)
    raise unless members(:first, :last) == [:first, :last, :last]
    puts :ok
  RUBY
  "custom_type_predicates_on_structs" => <<~'RUBY',
    module TypeExample
      def self.inspect_types(o, type)
        [o.is_a?(type), o.kind_of?(type), type === o]
      end
    end
    klass = Struct.new(:value)
    klass.class_eval("def is_a?(type); type == String; end")
    klass.class_eval("def kind_of?(type); type == Integer; end")
    obj = klass.new(2)
    raise unless TypeExample.inspect_types(obj, String) == [true, false, false]
    raise unless TypeExample.inspect_types(obj, Integer) == [false, true, false]
    raise unless TypeExample.inspect_types(obj, klass) == [false, false, true]
    klass.define_singleton_method(:===) { |_| false }
    raise unless TypeExample.inspect_types(obj, klass) == [false, false, false]
    puts :ok
  RUBY
  "literal_hash_copy_and_string_keys" => <<~'RUBY',
    # frozen_string_literal: false
    def options(input)
      { "one" => 1, two: nil, three: :ok, "four" => false }
    end
    def dynamic(input)
      { "one" => input.shift, two: input.shift, three: [], four: "mutable" }
    end
    first, second = options(0), options(1)
    first["one"] = 8
    first.delete(:two)
    raise unless second == { "one" => 1, two: nil, three: :ok, "four" => false }
    raise unless second.keys.first.frozen? && second.keys.first.equal?(-"one")
    a, b = dynamic([1, 2]), dynamic([3, 4])
    a[:three] << 1
    a[:four] << "!"
    raise unless b.values == [3, 4, [], "mutable"]
    def literal_args(hash, array)
      array << "one"
      hash["one"] = array
      [hash["one"], hash.key?("one"), hash.fetch("one", :absent)]
    end
    identity = {}.compare_by_identity
    identity[-"one"] = :canonical
    captured = []
    raise unless literal_args(identity, captured) == [nil, false, :absent]
    raise if captured.first.frozen?
    captured.first << "!"
    raise unless identity.size == 2
    observed = Hash.new { |_, k| [k.frozen?, k.equal?(-"one")] }
    def default_key(h); h["one"]; end
    raise unless default_key(observed) == [false, false]
    GC.verify_compaction_references(expand_heap: true, toward: :empty)
    raise unless options(2).keys == ["one", :two, :three, "four"]
    puts :ok
  RUBY
  "anonymous_rest_forwarding" => <<~'RUBY',
    class ForwardingExample
      def receive(*pos, **kwargs); [pos, kwargs]; end
      def forward(head, *); receive(head, *, tag: :ok); end
      def forward_keys(head, **); receive(head, **); end
    end
    sample = ForwardingExample.new
    raise unless sample.forward(:start, 9, {flag: true}) == [[:start, 9, {flag: true}], {tag: :ok}]
    raise unless sample.forward_keys(:start, flag: true) == [[:start], {flag: true}]
    puts :ok
  RUBY
  "splat_conversion_and_qualified_lexical_scope" => <<~'RUBY',
    module Origin
      VALUE = :outside
    end
    module Scope
      module Origin
        VALUE = :shadow
        module Worker; end
      end
    end
    module Scope::Origin::Worker
      def self.answer
        Origin::VALUE
      end
    end
    class Convertible
      def to_a; [:splat]; end
      def to_ary; [:destructure]; end
    end
    rows = [["field", 1], ["name", 2]]
    p Scope::Origin::Worker.answer
    p [*nil, *Convertible.new, *{x: 1}]
    p rows.to_h { |name, *rest| [name, rest] }
    a, = Convertible.new
    p a
    [[], [1], [1, 2], [1, 2, 3], [1, 2, 3, 4, 5]].each do |row|
      first, second, *tail = row
      head, *middle, prelast, last = row
      p [first, second, tail, head, middle, prelast, last]
    end
  RUBY

  "arithmetic_and_bignum" => <<~'RUBY',
    puts 1 + 2 * 3 - 4
    puts 7 / 2
    puts(-7 / 2)
    puts(-7 % 3)
    puts 1.5 + 2
    puts 2 + 1.5
    puts 4611686018427387903 + 1
    puts (1 << 40) * (1 << 40)
    puts (10 & 6), (10 | 5), (10 ^ 6), (16 >> 2)
  RUBY

  "strings_and_interpolation" => <<~'RUBY',
    # frozen_string_literal: true
    s = +"hello"
    s << " "
    s << "world"
    n = 42
    puts "#{s} #{n} #{nil} #{:ok}"
    puts s.start_with?("hel"), s.end_with?("rld"), s.include?("lo w"), s.length, s.bytesize, "".empty?
    puts ("a" + "b") == "ab", "ab" != "ac"
  RUBY

  "arrays_hashes_and_inlined_blocks" => <<~'RUBY',
    a = [1, 2, 3, 4, 5]
    puts a.map { |x| x * 2 }.join(",")
    puts a.select { |x| x > 2 }.join(",")
    puts a.reject { |x| x.even? }.join(",")
    puts a.any? { |x| x == 4 }, a.all? { |x| x > 0 }, a.none? { |x| x < 0 }
    puts a.find { |x| x > 3 }
    sum = 0
    5.times { |i| sum += i }
    puts sum
    sum2 = 0
    1.upto(4) { |i| sum2 += i }
    puts sum2
    h = { a: 10, b: 20 }
    out = []
    h.each { |k, v| out << "#{k}=#{v}" }
    puts out.sort.join(",")
    puts h.key?(:a), h.key?(:z), h.fetch(:z, 99)
  RUBY

  "classes_inheritance_attrs_mixins" => <<~'RUBY',
    module Greetable
      def shout
        greet.upcase
      end
    end

    class Base
      include Greetable
      attr_reader :name
      attr_accessor :count
      def initialize(name, count = 1)
        @name = name
        @count = count
      end
      def greet
        "hi #{@name}"
      end
    end

    class Sub < Base
      def greet
        super() + "!"
      end
    end

    b = Base.new("ruby")
    s = Sub.new("rubun", 3)
    s.count += 2
    puts b.greet, b.shout, s.greet, s.shout, s.name, s.count
  RUBY

  "kwargs_optionals_splats_blocks_yield" => <<~'RUBY',
    def calc(a, b = 10, *rest, mult: 1, **extra)
      base = a + b + rest.sum
      base * mult + extra.size
    end
    puts calc(1)
    puts calc(1, 2, 3, 4, mult: 2, foo: 1, bar: 2)

    def with_twice(x)
      yield(x) + yield(x * 2)
    end
    puts with_twice(5) { |v| v + 1 }

    fn = ->(x, y) { x * y }
    puts fn.call(6, 7)

    def make_adder(base)
      ->(x) { base += x; base }
    end
    add = make_adder(10)
    puts add.call(5), add.call(3)
  RUBY

  "exceptions_rescue_ensure_return" => <<~'RUBY',
    $log = []
    def test_ensure_return
      begin
        $log << "try"
        return "early"
      ensure
        $log << "ensure"
      end
    end
    puts test_ensure_return
    puts $log.join(",")

    def test_rescue(kind)
      begin
        raise ArgumentError, "bad arg" if kind == :arg
        raise RuntimeError, "boom" if kind == :rt
        "ok"
      rescue ArgumentError => e
        "arg:#{e.message}"
      rescue => e
        "std:#{e.message}"
      else
        "else_ok"
      ensure
        $log << "done_#{kind}"
      end
    end
    puts test_rescue(:arg), test_rescue(:rt), test_rescue(:ok)
    puts (raise("x") rescue "recovered")
    puts $log.join(",")
  RUBY

  "control_flow_case_while_break_next_masgn" => <<~'RUBY',
    def classify(x)
      case x
      when 0 then :zero
      when 1, 2 then :small
      when String then "str:#{x}"
      else :other
      end
    end
    puts classify(0), classify(2), classify("hi"), classify(9.9)

    i = 0
    acc = []
    res = while i < 10
      i += 1
      next if i.even?
      break :stopped if i > 7
      acc << i
    end
    puts acc.join(","), res

    a, b, *c, d = [1, 2, 3, 4, 5]
    puts "#{a}-#{b}-#{c.join('.')}-#{d}"
  RUBY

  "eval_direct_indirect_and_monkey_patch_deopt" => <<~'RUBY',
    class Greeter
      def hello(name)
        "aot:#{name}"
      end
    end

    module Helper
      def self.compute(x)
        x * 10
      end
    end

    # Direct eval accessing and mutating local variables (Bun-style per-method YARV fallback)
    def direct_eval_locals(n)
      x = n + 1
      eval("x = x * 2")
      x
    end

    # AOT method calling indirect eval / class_eval / instance_eval
    def run_all
      g = Greeter.new
      puts g.hello("before")
      puts Helper.compute(3)
      puts direct_eval_locals(5)

      # instance_eval string on AOT object
      puts g.instance_eval("hello('inst') + '!'")

      # Runtime monkey-patching of AOT-compiled instance & singleton methods via eval!
      # Watchpoint/epoch MUST immediately invalidate direct calls & inline caches!
      Greeter.class_eval("def hello(name); 'patched:' + name; end")
      eval("module Helper; def self.compute(x); x * 100; end; end")

      puts g.hello("after")
      puts Helper.compute(3)

      # Ensure YJIT is OFF (pure AOT + YARV interpreter fallback!)
      puts "yjit=#{defined?(RubyVM::YJIT) && RubyVM::YJIT.enabled?}"
    end

    run_all
  RUBY

  # ── Regression tests for every real bug encountered during rubun development ──

  # Bug: rubun_fcall_disp_m dispatched private fcalls with blocks via public send -> NoMethodError
  "regression_private_fcall_with_block" => <<~'RUBY',
    def top_level_with_block(x, mult: 2)
      yield(x * mult) + 1
    end

    class Box
      def run(v)
        secret_wrap(v, add: 3) { |n| n * 10 }
      end

      def run_explicit(v, &blk)
        secret_wrap(v, add: 1, &blk)
      end

      private

      def secret_wrap(x, add: 0)
        yield(x + add)
      end
    end

    class SubBox < Box
      def run_sub(v)
        secret_wrap(v, add: 5) { |n| n + 100 }
      end
    end

    puts top_level_with_block(4) { |n| n + 2 }
    puts top_level_with_block(4, mult: 5) { |n| n - 1 }
    b = Box.new
    puts b.run(7)
    puts b.run_explicit(7) { |n| n * n }
    puts SubBox.new.run_sub(2)
  RUBY

  # Bug: Native CFUNC watchpoints (rubun_wp_mod_method / mixin / singleton_method) must
  # invalidate AOT call caches across include/prepend/extend/define_method/alias/remove/singleton
  # WITHOUT breaking user method_added / singleton_method_added hooks.
  "regression_watchpoints_mixin_singleton_define_method" => <<~'RUBY',
    $hooks = []

    module OverridePrepend
      def val
        "prepended:" + super
      end
    end

    module AddedMixin
      def mixed
        "from_mixin"
      end
    end

    class Target
      def self.method_added(name)
        $hooks << "ma:#{name}"
      end
      def self.singleton_method_added(name)
        $hooks << "sma:#{name}"
      end

      def val
        "orig"
      end

      def compute(x)
        x + 1
      end
    end

    def call_target(t)
      [t.val, t.compute(10)]
    end

    t1 = Target.new
    t2 = Target.new
    puts call_target(t1).join("|")

    # 1. define_singleton_method on one instance must NOT corrupt sibling instance
    t1.define_singleton_method(:val) { "singleton_t1" }
    puts "#{t1.val}|#{t2.val}"

    # 2. extend on instance
    t2.extend(AddedMixin)
    puts t2.mixed

    # 3. prepend on class invalidates cached AOT dispatch
    Target.prepend(OverridePrepend)
    puts call_target(t2).join("|")

    # 4. define_method + alias_method override
    Target.class_eval do
      alias_method :orig_compute, :compute
      define_method(:compute) { |x| orig_compute(x) * 3 }
    end
    puts call_target(t2).join("|")

    # 5. class singleton method redefinition
    def Target.tag; "v1"; end
    puts Target.tag
    def Target.tag; "v2"; end
    puts Target.tag

    puts $hooks.include?("ma:val")
    puts $hooks.include?("sma:tag")
  RUBY

  # Bug: super / super() / super(arg) + visibility across inheritance & prepend chains
  "regression_super_and_visibility_dispatch" => <<~'RUBY',
    module Logging
      def process(a, b = 10)
        "log(#{super})"
      end
    end

    class Parent
      def process(a, b = 10)
        "parent:#{a}:#{b}"
      end

      def call_prot(other)
        other.secret_num + helper_val
      end

      protected

      def secret_num
        42
      end

      private

      def helper_val
        8
      end
    end

    class Child < Parent
      prepend Logging

      def process(a, b = 20)
        "child[#{super(a + 1, b)}]"
      end
    end

    c = Child.new
    p1 = Parent.new
    puts c.process(5)
    puts c.process(5, 99)
    puts c.call_prot(p1)
    puts p1.call_prot(c)
  RUBY

  # Bug: Non-local return from blocks, break with values, nested shared closures
  "regression_closures_nonlocal_return_and_break" => <<~'RUBY',
    def find_first_gt(arr, limit)
      arr.each do |x|
        return x * 10 if x > limit
      end
      -1
    end

    def nested_closure_sum(arr)
      total = 0
      mult = 1
      arr.each do |x|
        f = ->(v) { total += v * mult; mult += 1 }
        f.call(x)
      end
      [total, mult]
    end

    res_break = [1, 2, 3, 4, 5].each do |x|
      break x * 100 if x == 3
    end

    mapped = [1, 2, 3, 4].map do |x|
      next 0 if x.even?
      x * 3
    end

    puts find_first_gt([1, 3, 7, 9], 5)
    puts find_first_gt([1, 2, 3], 10)
    puts nested_closure_sum([2, 3, 5]).join(",")
    puts res_break
    puts mapped.join(",")
  RUBY

  # Bug: Forwarding *args, **kwargs, &block across AOT methods and CRuby C methods
  "regression_kwarg_splats_and_block_forwarding" => <<~'RUBY',
    def inner(a, b = 2, *rest, scale: 1, **kw)
      val = (a + b + rest.sum) * scale + kw.values.sum
      block_given? ? yield(val) : val
    end

    def forwarder(*args, **kwargs, &blk)
      inner(*args, **kwargs, &blk)
    end

    def forward_to_c(hash, key, &blk)
      hash.fetch(key, &blk)
    end

    puts forwarder(3)
    puts forwarder(3, 4, 5, scale: 2, x: 1, y: 2)
    puts forwarder(3, 4, scale: 3) { |v| v + 100 }
    puts forward_to_c({ a: 1 }, :a) { 999 }
    puts forward_to_c({ a: 1 }, :missing) { |k| "miss:#{k}" }
  RUBY

  # Bug: Multibyte UTF-8 strings, regex flags, and non-ASCII interpolation
  "regression_utf8_strings_regex_and_encoding" => <<~'RUBY',
    # encoding: utf-8
    s = "Ação » Rápida — 🚀"
    puts s.length
    puts s.bytesize
    puts s.encoding.name
    puts s.include?("»")
    puts s.gsub(/»/, "->")
    puts ("CAFÉ" =~ /café/i) == 0
    puts "Olá #{s}!"
  RUBY

  # Bug: eval inside blocks/lambdas, binding local_variable_get/set, class_eval & module_eval
  "regression_eval_binding_and_dynamic_closures" => <<~'RUBY',
    def eval_inside_block(nums)
      nums.map do |n|
        eval("n * n + 1")
      end
    end

    def binding_mutation(start)
      val = start
      b = binding
      b.local_variable_set(:val, b.local_variable_get(:val) + 15)
      val
    end

    module DynMod
    end
    DynMod.module_eval("def self.ping(s); 'pong:' + s; end")

    puts eval_inside_block([1, 2, 3, 4]).join(",")
    puts binding_mutation(27)
    puts DynMod.ping("ok")
  RUBY

  # Bug (reported from real Rails test suite): constants defined inside `class << self`
  # (e.g. `module Github; class << self; CHECK_REPOS_SHOWN = 100; def check_app ...`)
  # must be resolved via lexical singleton class `#<Class:Mod>` BEFORE outer module/Object,
  # while `def self.foo` OUTSIDE `class << self` must NOT see singleton-class constants over Mod!
  "regression_singleton_class_lexical_constants" => <<~'RUBY',
    module GithubLike
      OUTER_TAG = "outer"
      SHADOW = "from_module"

      class << self
        CHECK_REPOS_SHOWN = 100
        SHADOW = "from_sclass"

        def check_app(n)
          "shown=#{CHECK_REPOS_SHOWN}:outer=#{OUTER_TAG}:shadow=#{SHADOW}:def=#{defined?(CHECK_REPOS_SHOWN)}:n=#{n}"
        end

        def check_in_block(items)
          items.map { |x| "#{x}:#{CHECK_REPOS_SHOWN}:#{OUTER_TAG}" }.join("|")
        end

        def check_yarv_eval(n)
          eval("CHECK_REPOS_SHOWN + n").to_s + ":#{OUTER_TAG}"
        end
      end

      def self.read_outside_shadow
        SHADOW
      end
    end

    module SiteQueryLogLike
      class << self
        MAX_PARAM_CHARS = 200
        MAX_PARAMS_CHARS = 4_000

        def encurtar(s)
          s.length > MAX_PARAM_CHARS ? s[0, MAX_PARAM_CHARS] : "#{s}:#{MAX_PARAM_CHARS}:#{MAX_PARAMS_CHARS}"
        rescue NameError => e
          "NAME_ERROR:#{e.message}"
        end
      end
    end

    module OuterNS
      O_VAL = 1
      module InnerNS
        I_VAL = 2
        class << self
          S_VAL = 3
          def all_vals
            [S_VAL, I_VAL, O_VAL]
          end
        end
      end
    end

    class BaseSvc
      class << self
        BASE_SC = 42
      end
    end

    class SubSvc < BaseSvc
      class << self
        SUB_SC = 7
        def pair
          [SUB_SC, BASE_SC]
        end
      end
    end

    puts GithubLike.check_app(5)
    puts GithubLike.check_in_block([1, 2])
    puts GithubLike.check_yarv_eval(7)
    puts GithubLike.read_outside_shadow
    puts SiteQueryLogLike.encurtar("abc")
    puts OuterNS::InnerNS.all_vals.join(",")
    puts SubSvc.pair.join(",")
  RUBY

  # Regression: 2-arg String#[beg, len] and Array#[beg, len] fast path (rubun_aref2)
  "regression_aref2_string_and_array" => <<~'RUBY',
    def slice_str(s, a, b)
      s[a, b]
    end

    def slice_ary(arr, a, b)
      arr[a, b]
    end

    s = "hello world"
    u = "olá 🚀 mundo"
    a = [10, 20, 30, 40, 50]
    vals = [
      slice_str(s, 0, 5),
      slice_str(s, 6, 5),
      slice_str(s, -5, 3),
      slice_str(s, 11, 2),
      slice_str(s, 12, 2),
      slice_str(s, 0, -1),
      slice_str(u, 2, 4),
      slice_str(u, -5, 5),
      slice_ary(a, 1, 3),
      slice_ary(a, -2, 2),
      slice_ary(a, -99, 2),
      slice_ary(a, 5, 2),
      slice_ary(a, 6, 2),
      slice_ary(a, 1, -1),
    ]
    vals.each { |v| puts(v.is_a?(String) ? "S:#{v.bytesize}:#{v}" : "V:#{v.inspect}") }
    # Non-String/Array custom receiver with 2-arg []
    class CustomGrid
      def [](r, c); "cell:#{r}:#{c}"; end
    end
    g = CustomGrid.new
    puts slice_str(g, 3, 4)
  RUBY

  # Regression (Rails 8.1 suite): captured block-local vars MUST reset to nil on each iteration
  # in BOTH inlined loops (each/times) and non-inlined closure callbacks!
  "regression_captured_block_local_reset_each_iter" => <<~'RUBY',
    def yield_each(arr)
      i = 0
      while i < arr.length
        yield(arr[i])
        i += 1
      end
    end

    def run_inlined
      out = []
      [1, 2, 3].each do |n|
        if n == 1
          refusal = "blocked_#{n}"
        end
        reader = -> { refusal.nil? ? "nil" : refusal }
        out << "#{n}:#{reader.call}"
      end
      out.join("|")
    end

    def run_closure
      out = []
      yield_each([1, 2, 3]) do |n|
        if n == 1
          refusal = "blocked_#{n}"
        end
        reader = -> { refusal.nil? ? "nil" : refusal }
        out << "#{n}:#{reader.call}"
      end
      out.join("|")
    end

    puts "inlined=#{run_inlined}"
    puts "closure=#{run_closure}"
  RUBY

  # Regression (Rails 8.1 suite): __FILE__ must be absolute path (like CRuby) AND
  # Module#const_set / Module#remove_const (Rails stub_const) must bump rubun_const_epoch!
  "regression_source_file_abs_and_stub_const_epoch" => <<~'RUBY',
    module StubTarget
      LIMIT = 10
      def self.read_limit
        LIMIT
      end
      def self.my_file
        __FILE__
      end
    end

    # __FILE__ must be an absolute path ending with this file's basename
    f = StubTarget.my_file
    puts "abs=#{f.start_with?('/')} base=#{File.basename(f) == File.basename(__FILE__)} eq=#{f == __FILE__}"

    # Prime RubunConstCache with initial value (10)
    puts "c1=#{StubTarget.read_limit}"
    # Simulate Rails ActiveSupport::Testing::ConstantStubbing#stub_const (remove_const + const_set)
    puts "priv_rm=#{!StubTarget.respond_to?(:remove_const)} priv_inc=#{StubTarget.respond_to?(:remove_const, true)}"
    StubTarget.send(:remove_const, :LIMIT)
    StubTarget.const_set(:LIMIT, 999)
    puts "c2=#{StubTarget.read_limit}"
    StubTarget.send(:remove_const, :LIMIT)
    StubTarget.const_set(:LIMIT, 10)
    puts "c3=#{StubTarget.read_limit}"
  RUBY

  "regression_per_iteration_closure_capture" => <<~'RUBY',
    class CaptureSuite
      def run_all
        # 1. Inlined .each with deferred lambdas + shared outer mutable counter
        outer_sum = 0
        fns = []
        %w[general monitoring alerts history].each do |section|
          tag = "sec:#{section}"
          fns << -> { outer_sum += 1; "#{tag}|#{outer_sum}" }
        end
        r1 = fns.map(&:call)

        # 2. Inlined .each_with_index with deferred closures
        fns2 = []
        %w[a b c].each_with_index do |v, idx|
          fns2 << -> { "#{idx}=#{v}" }
        end
        r2 = fns2.map(&:call)

        # 3. Inlined .times with deferred closures
        fns3 = []
        3.times { |n| doubled = n * 2; fns3 << -> { "#{n}:#{doubled}" } }
        r3 = fns3.map(&:call)

        # 4. Non-inlined iterator (each_with_object) with deferred closures
        fns4 = %w[x y z].each_with_object([]) do |item, acc|
          up = item.upcase
          acc << -> { "#{item}->#{up}" }
        end
        r4 = fns4.map(&:call)

        # 5. Block-local variable not assigned on every iteration must start nil
        seen = []
        [true, false, true].each do |flag|
          note = "set" if flag
          seen << -> { note.inspect }
        end
        r5 = seen.map(&:call)

        [r1, r2, r3, r4, r5, outer_sum]
      end
    end

    res = CaptureSuite.new.run_all
    GC.verify_compaction_references(expand_heap: true, toward: :empty) if GC.respond_to?(:verify_compaction_references)
    puts res.inspect
  RUBY

  "regression_singleton_watchpoint_private_minitest_mock" => <<~'RUBY',
    # BasicObject#singleton_method_{added,removed,undefined} MUST remain private
    # so Minitest::Mock (subclass of BasicObject undef'ing public instance_methods)
    # does not undef them and break `def mock.call`.
    %i[singleton_method_added singleton_method_removed singleton_method_undefined].each do |m|
      raise "#{m} became public!" if BasicObject.public_method_defined?(m)
      raise "#{m} missing as private!" unless BasicObject.private_method_defined?(m)
    end
    class MiniMock < BasicObject
      instance_methods.each do |m|
        undef_method m unless m.to_s.start_with?("__") || m == :object_id || m == :equal?
      end
      def method_missing(sym, *args)
        ::Kernel.raise ::NoMethodError, "unmocked #{sym}"
      end
    end
    def run_mini_mock
      mm = MiniMock.new
      def mm.call(x)
        x * 3
      end
      mm.call(7)
    end
    puts "mock_ok=#{run_mini_mock}"
  RUBY

  "regression_inlined_loop_recv_shadow_and_block_locals" => <<~'RUBY',
    # Regression for segfault in nested array/hash reference builder:
    # `hash.reject { |hash| hash[:key].nil? }` shadowed `lv_hash` with QNIL before `rarray_aref(lv_hash, _i)`!
    # Also covers receiver reassignment inside block, explicit `; local` block-locals,
    # nested inlined loop sharing outer block-local, and multi-arg splat with GC.compact in optional default.
    class LoopShadowSuite
      Ref = Struct.new(:invoice_access_key, :tax_document)

      def initialize(refs)
        @refs = refs
      end

      def invoice_references
        @refs
      end

      def build_hash_with_invoices_references_keys
        hash = invoice_references.map { |value| { key: value&.invoice_access_key } }
        r = hash.reject { |hash| hash[:key].nil? }
        [r, hash.length]
      end

      def build_hash_with_external
        hash = invoice_references.filter_map do |value|
          { key: value&.invoice_access_key } if value&.tax_document.nil?
        end
        hash.reject { |hash| hash[:key].nil? }
      end

      def each_shadow_and_reassign
        arr = [10, 20, 30]
        seen = []
        arr.each do |arr|
          seen << arr
        end
        arr2 = [1, 2, 3]
        seen2 = []
        arr2.each do |x|
          seen2 << x
          arr2 = nil
        end
        [seen, arr, seen2, arr2]
      end

      def explicit_block_local_and_nested_inlined
        y = 100
        res = []
        [1, 2, 3].each do |x; y|
          y = x * 10
          sum = 0
          [1, 2].each do |z|
            sum += y + z
          end
          res << sum
        end
        [res, y]
      end

      def pairs(source)
        source&.map { |first, second| [first, second] }
      end

      def count_pairs(source)
        source&.count { |a, b| break :stop if b == :stop; a }
      end

      def skip_limit(source, counter)
        source&.upto(counter << :evaluated) { raise }
      end

      def splat_optional_gc_compact
        fn = lambda { |pairs|
          pairs.map do |a, b = (GC.compact if GC.respond_to?(:compact); :def_b), *rest|
            [a, b, rest]
          end
        }
        fn.call([[1, 2, 3, 4], [10], [7, 8]])
      end
    end

    s = LoopShadowSuite.new([
      LoopShadowSuite::Ref.new("k1", nil),
      LoopShadowSuite::Ref.new(nil, nil),
      LoopShadowSuite::Ref.new("k2", :doc)
    ])
    puts s.build_hash_with_invoices_references_keys.inspect
    puts s.build_hash_with_external.inspect
    puts s.each_shadow_and_reassign.inspect
    puts s.explicit_block_local_and_nested_inlined.inspect
    puts s.splat_optional_gc_compact.inspect
    coercible = Object.new
    coercible.define_singleton_method(:to_ary) { [:coerced, 4] }
    puts s.pairs([1, [], [2, 3, 4], coercible]).inspect
    puts s.pairs({ first: 1, second: 2 }).inspect
    puts s.pairs(nil).inspect
    limit_calls = []
    puts [s.skip_limit(nil, limit_calls), limit_calls].inspect
    puts [s.count_pairs([[true, 1], [false, 2]]), s.count_pairs([[true, :stop]])].inspect
    range = Object.new
    range.define_singleton_method(:upto) { |limit| limit.size }
    puts [s.skip_limit(range, limit_calls), limit_calls].inspect
    class OverriddenPairs < Array
      def map
        [yield(:override, 3)]
      end
    end
    puts s.pairs(OverriddenPairs.new).inspect
    original = Array.instance_method(:map)
    begin
      Array.class_eval("def map; yield(:changed, :method); end")
      puts s.pairs([]).inspect
    ensure
      Array.define_method(:map, original)
    end
  RUBY
}

passed = 0
failed = 0

def run_compile(extra_args)
  Open3.capture3(*COMPILER_CMD, "compile", *extra_args)
end

Dir.mktmpdir("rubun_test_") do |dir|
  TESTS.each do |name, code|
    rb_path = File.join(dir, "#{name}.rb")
    bin_path = File.join(dir, name)
    File.write(rb_path, code)

    ref_out, ref_err, ref_st = Open3.capture3(RUBY_BIN, "--disable-yjit", rb_path)
    unless ref_st.success?
      warn "[SETUP FAIL] #{name}: CRuby failed: #{ref_err}"
      failed += 1
      next
    end

    c_out, c_err, c_st = run_compile([rb_path, "-o", bin_path, "--split-parts", "1", "-O", "2"])
    unless c_st.success?
      warn "[COMPILE FAIL] #{name}:\n#{c_out}\n#{c_err}"
      failed += 1
      next
    end

    got_out, got_err, got_st = Open3.capture3(bin_path)
    if got_st.success? && got_out == ref_out
      puts "[PASS] #{name}"
      passed += 1
    else
      warn "[FAIL] #{name}"
      warn "  exit: #{got_st.exitstatus} stderr: #{got_err}"
      warn "  expected:\n#{ref_out}"
      warn "  got:\n#{got_out}"
      failed += 1
    end
  end

  # Regression: --split-parts 4 intra-part extern "C" deduplication (catches Rust error[E0428]!)
  begin
    sp_rb = File.join(dir, "split_parts_dedup.rb")
    sp_bin = File.join(dir, "split_parts_dedup")
    code = +"# frozen_string_literal: true\n"
    12.times do |i|
      code << <<~RUBY
        class SplitWorker#{i}
          def initialize(v); @v = v; end
          def step(x); @v + x + #{i}; end
          def cross(other, x); other.step(x) + step(x); end
        end
      RUBY
    end
    code << <<~'RUBY'
      ws = (0...12).map { |i| Object.const_get("SplitWorker#{i}").new(i * 3) }
      total = 0
      ws.each_with_index { |w, i| total += w.cross(ws[(i + 1) % 12], i) }
      puts "split_total=#{total}"
    RUBY
    File.write(sp_rb, code)
    ref_out, _, ref_st = Open3.capture3(RUBY_BIN, "--disable-yjit", sp_rb)
    c_out, c_err, c_st = run_compile([sp_rb, "-o", sp_bin, "--split-parts", "4", "-O", "2"])
    if ref_st.success? && c_st.success?
      got_out, got_err, got_st = Open3.capture3(sp_bin)
      if got_st.success? && got_out == ref_out
        puts "[PASS] regression_multi_part_split_extern_dedup (--split-parts 4)"
        passed += 1
      else
        warn "[FAIL] regression_multi_part_split_extern_dedup: got=#{got_out.inspect} exp=#{ref_out.inspect} err=#{got_err}"
        failed += 1
      end
    else
      warn "[COMPILE FAIL] regression_multi_part_split_extern_dedup:\n#{c_out}\n#{c_err}"
      failed += 1
    end
  end

  # Regression: Puma LoadError on require_relative when Kernel#require watchpoint wrapped require_relative!
  begin
    req_dir = File.join(dir, "req_proj")
    FileUtils.mkdir_p(File.join(req_dir, "sub", "deep"))
    File.write(File.join(req_dir, "sub", "deep", "leaf.rb"), <<~'RUBY')
      module DeepLeaf
        def self.answer
          "leaf_ok"
        end
      end
    RUBY
    File.write(File.join(req_dir, "sub", "mid.rb"), <<~'RUBY')
      require_relative "deep/leaf"
      class MidPatcher
        def self.value
          DeepLeaf.answer + ":mid"
        end
      end
      # Also verify dynamically required file can monkey-patch an AOT class!
      class DynTarget
        def greet
          "patched_by_require"
        end
      end
    RUBY
    entry_rb = File.join(req_dir, "entry.rb")
    entry_bin = File.join(dir, "req_entry_bin")
    File.write(entry_rb, <<~RUBY)
      class DynTarget
        def greet
          "aot_before_require"
        end
      end
      t = DynTarget.new
      puts t.greet
      $LOAD_PATH.unshift(#{req_dir.inspect})
      require "sub/mid"
      puts MidPatcher.value
      puts t.greet
    RUBY
    ref_out, ref_err, ref_st = Open3.capture3(RUBY_BIN, "--disable-yjit", entry_rb)
    c_out, c_err, c_st = run_compile([entry_rb, "-o", entry_bin, "--split-parts", "1", "-O", "2"])
    if ref_st.success? && c_st.success?
      got_out, got_err, got_st = Open3.capture3(entry_bin)
      if got_st.success? && got_out == ref_out
        puts "[PASS] regression_require_relative_watchpoint"
        passed += 1
      else
        warn "[FAIL] regression_require_relative_watchpoint:\n  exp=#{ref_out.inspect}\n  got=#{got_out.inspect}\n  err=#{got_err}"
        failed += 1
      end
    else
      warn "[COMPILE FAIL] regression_require_relative_watchpoint:\n#{ref_err}\n#{c_out}\n#{c_err}"
      failed += 1
    end
  end

  # Regression: --patch-bundle under BOTH --disable-yjit, --yjit (RUBUN_YJIT_DUAL=1 & 0)
  begin
    pb_rb = File.join(dir, "patch_mod.rb")
    ext = RUBY_PLATFORM.include?("darwin") ? "bundle" : "so"
    pb_out = File.join(dir, "patch_mod_test.#{ext}")
    File.write(pb_rb, <<~'RUBY')
      class PatchCalc
        def initialize(base)
          @base = base
        end

        def compute(n)
          sum = @base
          i = 0
          while i < n
            sum += i * 2
            i += 1
          end
          sum
        end

        def label
          "aot_label"
        end
      end

      module PatchLookup
        VALUE = Object.new
        FIELD_KIND = Struct.new(:name)

        def self.names_in(rows)
          rows.map { |row| PatchLookup::FIELD_KIND.new(row).name }
        end

        def self.contains_kind?(rows)
          rows.any? { |row| row.is_a?(PatchLookup::FIELD_KIND) }
        end
        def self.read(names, hash = nil)
          names.map do |name|
            case name
            when :key then hash["name"]
            when :lexical then VALUE
            when :qualified then PatchLookup::VALUE
            when :missing then MISSING
            when :missing_path then MISSING::TOKEN
            when :qualified_missing then PatchLookup::MISSING::TOKEN
            end
          end
        end
      end

      class PatchSelfDispatch
        def total(n)
          i = 0
          sum = 0
          while i < n
            sum += score(i)
            i += 1
          end
          sum
        end

        private

        def score(n)
          n + 2
        end
      end

      class PatchKeywordLoop
        def calculate(n, start:, scale:, bias: 2)
          i = 0
          total = start + bias
          while i < n
            total += scale
            i += 1
          end
          total
        end

        def forward_callback(receiver, n, **opts)
          while n > 0
            n -= 1
          end
          receiver.inspect_origin(**opts)
        end

        def extras(n, first: 1, **rest)
          i = 0
          while i < n
            first += i
            i += 1
          end
          [first, rest]
        end
      end

      module PatchSclassSvc
        SHADOW = "mod"
        class << self
          CHECK_REPOS_SHOWN = 100
          MAX_PARAM_CHARS = 200
          SHADOW = "sclass"
          def summarize
            "#{CHECK_REPOS_SHOWN}:#{MAX_PARAM_CHARS}:#{SHADOW}:#{defined?(CHECK_REPOS_SHOWN)}"
          end
        end
        def self.outside_shadow
          SHADOW
        end
      end

      # Bug #2 regression: singleton method compiled as AOT stub here, then reopened
      # in another file BEFORE Rubun.activate_aot! (e.g. split monkey-patch files).
      # Direct calls (if rubun_ov[slot] == 0) MUST NOT call the dead stub!
      module PatchOverridden
        def self.token
          ""
        end

        def self.live_token
          "AOT_LIVE"
        end
      end

      module PatchLiterals
        def self.values(n)
          i = 0
          while i < n
            i += 1
          end
          ["mutable-literal", /lazy-pattern/im, /binary-pattern/n]
        end
      end

      module PatchCaller
        def self.dynamic_compute(receiver)
          i = 0
          while i < 2
            i += 1
          end
          receiver.compute(i)
        end

        def self.construct(klass, value)
          i = 0
          while i < 1
            i += 1
          end
          klass.new(value)
        end

        def self.render_token
          "meta:#{PatchOverridden.token}"
        end

        def self.render_live
          "live:#{PatchOverridden.live_token}"
        end
      end
    RUBY
    pb_rb_real = File.realpath(pb_rb)
    c_out, c_err, c_st = run_compile(["--patch-bundle", pb_rb_real, "-o", pb_out, "--split-parts", "2", "-O", "2"])
    if c_st.success?
      runner = <<~RUBY
        # Bug #1 regression: non-Rails ActionView::OutputBuffer without safe_expr_append=
        module ActionView
          class OutputBuffer
            def initialize(buf = ""); @raw_buffer = +buf; end
            def <<(v); @raw_buffer << v.to_s; self; end
            def safe_concat(v); @raw_buffer << v.to_s; self; end
            def to_s; @raw_buffer; end
          end
        end
        # Bug #3 regression: non-Rails ActiveSupport::IsolatedExecutionState without @scope/isolation_level=
        module ActiveSupport
          module IsolatedExecutionState
            def self.[](k); (Thread.current[:_rh_custom_ies] ||= {})[k]; end
            def self.[]=(k, v); (Thread.current[:_rh_custom_ies] ||= {})[k] = v; end
          end
        end
        require #{pb_rb_real.inspect}
        # Reopen PatchOverridden.token BEFORE Rubun.activate_aot! (simulating authenticity_token.rb)
        eval("module PatchOverridden; def self.token; 'REAL_86_CHAR_TOKEN'; end; end", TOPLEVEL_BINDING, "reopen_override.rb", 1)
        require #{pb_out.inspect}
        Rubun.activate_aot!
        mutable, utf8_pattern, binary_pattern = PatchLiterals.values(1)
        mutable << "!"
        GC.verify_compaction_references
        fresh, utf8_again, binary_again = PatchLiterals.values(2)
        raise unless fresh == "mutable-literal" && !mutable.equal?(fresh)
        raise unless utf8_again.equal?(utf8_pattern) && utf8_again.frozen? && utf8_again.match?("LAZY-PATTERN")
        raise unless binary_again.equal?(binary_pattern) && binary_again.options == /binary-pattern/n.options
        ob = ActionView::OutputBuffer.new
        ob << "ok"
        ActiveSupport::IsolatedExecutionState[:rh_key] = 42
        c = PatchCalc.new(10)
        dual_active = !RubyVM::InstructionSequence.of(PatchSclassSvc.method(:summarize)).nil?
        srcloc_ok = PatchCalc.instance_method(:compute).source_location == [#{pb_rb_real.inspect}, 6] &&
                    c.method(:compute).source_location == [#{pb_rb_real.inspect}, 6]
        raise "bad source_location: \#{PatchCalc.instance_method(:compute).source_location.inspect}" unless srcloc_ok
        unless RubyVM::YJIT.enabled?
          require "weakref"
          raise "lookup compiled to Ruby" if RubyVM::InstructionSequence.of(PatchLookup.method(:read))
          rows_class = Class.new do
            include Enumerable
            def initialize(rows); @rows = rows; end
            def each(...); @rows.each(...); end
          end
          raise "iterator compiled to Ruby" if RubyVM::InstructionSequence.of(PatchLookup.method(:names_in))
          raise unless PatchLookup.names_in(rows_class.new([:red, :blue])) == [:red, :blue]
          GC.verify_compaction_references(expand_heap: true, toward: :empty)
          raise unless PatchLookup.contains_kind?(rows_class.new([nil, PatchLookup::FIELD_KIND.new(:green)]))
          read = ->(hash) { PatchLookup.read([:key], hash).first }
          raise unless read.call({"name" => nil}).nil? && read.call({"name" => false}) == false
          default = Hash.new { |_, key| key << "!" }
          first = read.call(default)
          raise unless first == "name!" && read.call(default) == first && !read.call(default).equal?(first)
          identity = {}.compare_by_identity
          identity[-"name"] = :frozen_key
          raise unless read.call(identity).nil?
          derived = Class.new(Hash) { def [](key); key << "?"; end }.new
          raise unless read.call(derived) == "name?"
          custom = Object.new
          custom.define_singleton_method(:[]) { |key| key << "*" }
          raise unless read.call(custom) == "name*"
          original_predicate = Hash.instance_method(:compare_by_identity?)
          begin
            Hash.define_method(:compare_by_identity?) { raise "predicate override dispatched" }
            raise unless read.call(identity).nil? && read.call({"name" => 1}) == 1
          ensure
            Hash.define_method(:compare_by_identity?, original_predicate)
          end
          original_get = Hash.instance_method(:[])
          begin
            Hash.define_method(:[]) { |key| key << "!" }
            raise unless read.call({}) == "name!"
          ensure
            Hash.define_method(:[], original_get)
          end
          missing_modules = (1..6).map { |i| Module.new.tap { |mod| mod.const_set(:TOKEN, i) } }
          PatchLookup.define_singleton_method(:const_missing) do |name|
            raise NameError unless name == :MISSING
            missing_modules.shift
          end
          first, second = PatchLookup.read([:missing, :missing])
          raise if first.equal?(second)
          raise unless PatchLookup.read([:missing_path, :missing_path, :qualified_missing, :qualified_missing]) == [3, 4, 5, 6]
          refs = 128.times.map do
            PatchLookup.send(:remove_const, :VALUE)
            value = PatchLookup.const_set(:VALUE, Object.new)
            raise unless PatchLookup.read([:lexical, :qualified]).all? { |item| value.equal?(item) }
            WeakRef.new(value)
          end
          2.times { GC.verify_compaction_references(expand_heap: true, toward: :empty) }
          raise "obsolete constants retained" unless refs.count(&:weakref_alive?) < 8
          raise unless refs.last.__getobj__.equal?(PatchLookup.read([:qualified]).first)
          PatchLookup.module_eval("VALUE = :reassigned")
          raise unless PatchLookup.read([:qualified, :lexical]) == [:reassigned, :reassigned]
          PatchLookup.private_constant(:VALUE)
          raise unless PatchLookup.read([:lexical]) == [:reassigned]
          begin
            PatchLookup.read([:qualified])
            raise "read private constant"
          rescue NameError
          end
          PatchLookup.public_constant(:VALUE)
          raise unless PatchLookup.read([:qualified]) == [:reassigned]
          PatchLookup.define_singleton_method(:const_missing) { |_| 1 }
          begin
            PatchLookup.read([:missing_path])
            raise "accepted an integer namespace"
          rescue TypeError => error
            raise unless error.message == "1 is not a class/module"
          end

          # A direct RubunIC call bypasses CRuby's CFUNC frame. A VM fallback emits :c_call.
          frames = 0
          trace = TracePoint.new(:c_call) { |tp| frames += 1 if tp.method_id == :compute }
          trace.enable do
            2.times { raise "dynamic result" unless PatchCaller.dynamic_compute(c) == 12 }
          end
          raise "AOT CFUNC dispatched via VM" unless frames.zero?
          c.define_singleton_method(:compute) { |_| :stub }
          raise "singleton stub ignored" unless PatchCaller.dynamic_compute(c) == :stub
          raise "other instance affected" unless PatchCaller.dynamic_compute(PatchCalc.new(1)) == 3
          c.singleton_class.remove_method(:compute)
          raise "singleton removal ignored" unless PatchCaller.dynamic_compute(c) == 12

          build = ->(klass) { PatchCaller.construct(klass, 10) }
          raise unless build.call(PatchCalc).is_a?(PatchCalc)
          # Capture the inherited constructor and exercise the same call site through each change.
          PatchCalc.define_singleton_method(:new) { |_| :stubbed_constructor }
          raise unless build.call(PatchCalc) == :stubbed_constructor
          Object.const_set(:PatchChild, Class.new(PatchCalc))
          raise unless build.call(PatchChild) == :stubbed_constructor
          PatchCalc.singleton_class.remove_method(:new)
          raise unless build.call(PatchChild).instance_of?(PatchChild)
          original_new = Time.method(:new)
          Time.define_singleton_method(:new) { |_| :travel_stub }
          raise unless build.call(Time) == :travel_stub && build.call(PatchCalc).is_a?(PatchCalc)
          Time.define_singleton_method(:new, original_new)
          raise unless build.call(Time).is_a?(Time)
          loop_object = PatchKeywordLoop.new
          callback = Object.new
          def callback.inspect_origin(**opts)
            [caller_locations(1, 1).first, opts]
          end
          origin, sent = loop_object.forward_callback(callback, 3, label: :example)
          call_line = File.readlines(#{pb_rb_real.inspect}).index { |line| line.include?("receiver.inspect_origin(**opts)") } + 1
          raise "incorrect forwarding frame" unless [origin.path, origin.lineno, origin.base_label, sent] ==
            [#{pb_rb_real.inspect}, call_line, "forward_callback", { label: :example }]
          method = loop_object.method(:calculate)
          raise unless method.parameters == [[:req, :n], [:keyreq, :start], [:keyreq, :scale], [:key, :bias]] && method.arity == 2
          # TracePoint distinguishes a native keyword wrapper from the original Ruby body.
          native_calls = []
          tp = TracePoint.new(:c_call) { |event| native_calls << 1 if event.method_id == :calculate }
          kwargs = { start: 3, scale: 5 }.freeze
          raise unless tp.enable { method.call(3, **kwargs) } == 20 && native_calls.size == 1
          raise unless loop_object.extras(3, first: 4, a: 2) == [7, { a: 2 }]
          raise unless loop_object.extras(0) == [1, {}]
          bad_calls = [
            [-> { method.call(0) }, "missing keywords: :start, :scale"],
            [-> { method.call(0, **kwargs, x: 1) }, "unknown keyword: :x"],
            [-> { method.call(**kwargs) }, "wrong number of arguments (given 0, expected 1; required keywords: start, scale)"]
          ]
          bad_calls.each do |operation, message|
            begin
              operation.call
              raise "accepted invalid arguments"
            rescue ArgumentError => err
              raise unless err.message == message
            end
          end
          child_method = Class.new(PatchKeywordLoop).new.method(:calculate)
          PatchKeywordLoop.class_eval { alias_method :calculation, :calculate }
          raise unless child_method.parameters == method.parameters && loop_object.method(:calculation).parameters == method.parameters
          PatchKeywordLoop.class_eval { def calculate(*changed); changed; end }
          raise unless method.parameters.size == 4 && loop_object.method(:calculate).parameters == [[:rest, :changed]]
          primary = PatchSelfDispatch.new
          raise unless primary.total(3) == 9
          child = Class.new(PatchSelfDispatch) { private; def score(n); n + 5; end }
          raise unless child.new.total(3) == 18
          primary.define_singleton_method(:score) { |n| n * 10 }
          raise unless primary.total(3) == 30
          primary.singleton_class.remove_method(:score)
          raise unless primary.total(3) == 9
          PatchSelfDispatch.prepend(Module.new { private; def score(n); n + 10; end })
          raise unless primary.total(3) == 33
          GC.verify_compaction_references(expand_heap: true, toward: :empty)
          raise unless PatchCaller.dynamic_compute(c) == 12
        end
        puts "before:\#{c.compute(5)}:\#{c.label}:ob=\#{ob}:ies=\#{ActiveSupport::IsolatedExecutionState[:rh_key]}:dual=\#{dual_active}"
        puts "sclass:\#{PatchSclassSvc.summarize}:\#{PatchSclassSvc.outside_shadow}"
        # stub_const watchpoint regression (remove_const + const_set must bump rubun_const_epoch!)
        PatchSclassSvc.send(:remove_const, :SHADOW)
        PatchSclassSvc.const_set(:SHADOW, "stubbed_mod")
        puts "stubbed:\#{PatchSclassSvc.outside_shadow}"
        puts "overridden:\#{PatchCaller.render_token}:\#{PatchCaller.render_live}"
        # Post-activate_aot! singleton_class.prepend MUST also invalidate rubun_ov direct calls!
        prep_mod = Module.new { def live_token; "PREP:" + super; end }
        PatchOverridden.singleton_class.prepend(prep_mod)
        PatchCalc.class_eval("def label; 'monkey_patched'; end")
        puts "after:\#{c.compute(5)}:\#{c.label}:\#{PatchCaller.render_live}"
      RUBY
      modes = [
        ["disable-yjit", {}, ["--disable-yjit"], false],
        ["yjit-auto-dual", {}, ["--yjit"], true],
        ["yjit-dual-1",  { "RUBUN_YJIT_DUAL" => "1" }, ["--yjit"], true],
        ["yjit-dual-0",  { "RUBUN_YJIT_DUAL" => "0" }, ["--yjit"], false],
      ]
      all_ok = true
      modes.each do |mname, menv, flags, exp_dual|
        expected = "before:30:aot_label:ob=ok:ies=42:dual=#{exp_dual}\nsclass:100:200:sclass:constant:mod\nstubbed:stubbed_mod\noverridden:meta:REAL_86_CHAR_TOKEN:live:AOT_LIVE\nafter:30:monkey_patched:live:PREP:AOT_LIVE\n"
        o, e, st = Open3.capture3(menv, RUBY_BIN, *flags, "-e", runner)
        unless st.success? && o == expected
          warn "[FAIL] regression_patch_bundle_and_yjit_dual_mode (#{mname}):\n  exp=#{expected.inspect}\n  got=#{o.inspect}\n  err=#{e}"
          all_ok = false
        end
      end
      if all_ok
        puts "[PASS] regression_patch_bundle_and_yjit_dual_mode (YJIT off / auto-dual / DUAL=1 / DUAL=0 + RH Bugs #1/#2/#3 + prepend)"
        passed += 1
      else
        failed += 1
      end
    else
      warn "[COMPILE FAIL] regression_patch_bundle_and_yjit_dual_mode:\n#{c_out}\n#{c_err}"
      failed += 1
    end
  end

  # Test --disallow-code-generation-from-strings (exact Bun flag!)
  dis_rb = File.join(dir, "disallow_eval.rb")
  dis_bin = File.join(dir, "disallow_eval")
  File.write(dis_rb, <<~'RUBY')
    def safe_math(x)
      x * x + 1
    end
    puts safe_math(7)
    begin
      eval("1 + 1")
      puts "UNEXPECTED_SUCCESS"
    rescue SecurityError => e
      puts "BLOCKED:#{e.class}"
    end
    begin
      "abc".instance_eval("upcase")
      puts "UNEXPECTED_INST"
    rescue SecurityError => e
      puts "BLOCKED_INST:#{e.class}"
    end
    # Block form of instance_eval still works even when string eval is disallowed!
    puts "abc".instance_eval { upcase }
  RUBY

  c_out, c_err, c_st = run_compile(["--disallow-code-generation-from-strings", dis_rb, "-o", dis_bin, "--split-parts", "1", "-O", "2"])
  if c_st.success?
    got_out, got_err, got_st = Open3.capture3(dis_bin)
    expected = "50\nBLOCKED:Rubun::EvalError\nBLOCKED_INST:Rubun::EvalError\nABC\n"
    if got_st.success? && got_out == expected
      puts "[PASS] disallow_code_generation_from_strings"
      passed += 1
    else
      warn "[FAIL] disallow_code_generation_from_strings\n  got: #{got_out.inspect}\n  err: #{got_err}"
      failed += 1
    end
  else
    warn "[COMPILE FAIL] disallow_code_generation_from_strings:\n#{c_out}\n#{c_err}"
    failed += 1
  end

  # Regression test for content-addressed incremental --cache-dir compilation (at full -O 3):
  # (1) cold -> 0 hits; (2) warm unchanged -> 100% hits; (3) 1-file body edit -> (N-1)/N hits;
  # (4) cross-part arity change -> affected parts auto-invalidate while untouched parts still hit;
  # (5) standalone mode with cross-part require_relative & ov_ptr monkey-patch invalidation.
  if COMPILER_CMD[0] != "ruby"
    inc_dir = File.join(dir, "inc_cache_test")
    cache_dir = File.join(inc_dir, "cache")
    FileUtils.mkdir_p(inc_dir)
    fa = File.join(inc_dir, "mod_a.rb")
    fb = File.join(inc_dir, "mod_b.rb")
    fc = File.join(inc_dir, "mod_c.rb")
    fd = File.join(inc_dir, "mod_d.rb")
    File.write(fa, "module IncA\n  def self.call_b(x); IncB.double(x) + 1; end\nend\n")
    File.write(fb, "module IncB\n  def self.double(x); x * 2; end\nend\n")
    File.write(fc, "module IncC\n  def self.greet(n); \"hi:\#{n}\"; end\nend\n")
    File.write(fd, "module IncD\n  def self.tag(v); \"tag:\#{v}\"; end\nend\n")
    files = [fa, fb, fc, fd].map { |p| File.realpath(p) }
    pb_inc = File.join(inc_dir, "inc_pb.#{RbConfig::CONFIG['DLEXT']}")

    parse_cache = lambda do |out|
      m = out.match(/cache: hits=(\d+)\/(\d+) misses=(\d+)/)
      m ? [m[1].to_i, m[2].to_i, m[3].to_i] : nil
    end
    run_inc_pb = lambda do |extra_rb = ""|
      code = files.map { |f| "require #{f.inspect}" }.join("; ") +
        "; require #{pb_inc.inspect}; Rubun.activate_aot!; " +
        "puts [IncA.call_b(5), IncB.double(4), IncC.greet('v'), IncD.tag(7)].join('|'); #{extra_rb}"
      Open3.capture3(RUBY_BIN, "--disable-yjit", "-e", code)
    end

    inc_ok = true
    inc_err = ""
    # 1. Cold build
    o1, e1, st1 = run_compile(["--patch-bundle", *files, "-o", pb_inc, "--split-parts", "16", "-O", "3", "--cache-dir", cache_dir])
    c1 = parse_cache.call(o1)
    if !st1.success? || !c1 || c1[0] != 0 || c1[1] < 2 || c1[2] != c1[1]
      inc_ok = false; inc_err = "cold build mismatch: st=#{st1.exitstatus} cache=#{c1.inspect}\n#{o1}\n#{e1}"
    end
    if inc_ok
      ro1, re1, rst1 = run_inc_pb.call("IncB.define_singleton_method(:double) { |x| x * 10 }; puts IncA.call_b(5)")
      unless rst1.success? && ro1 == "11|8|hi:v|tag:7\n51\n"
        inc_ok = false; inc_err = "cold run mismatch: got=#{ro1.inspect} err=#{re1}"
      end
    end

    # 2. Warm unchanged rebuild -> 100% cache hits
    if inc_ok
      o2, e2, st2 = run_compile(["--patch-bundle", *files, "-o", pb_inc, "--split-parts", "16", "-O", "3", "--cache-dir", cache_dir])
      c2 = parse_cache.call(o2)
      if !st2.success? || !c2 || c2[0] != c1[1] || c2[2] != 0
        inc_ok = false; inc_err = "warm build mismatch: st=#{st2.exitstatus} cache=#{c2.inspect}\n#{o2}\n#{e2}"
      end
    end

    # 3. Edit 1 file body (mod_c.rb) -> exactly 1 miss, all other parts hit!
    if inc_ok
      File.write(fc, "module IncC\n  def self.greet(n); \"hola:\#{n}\"; end\nend\n")
      o3, e3, st3 = run_compile(["--patch-bundle", *files, "-o", pb_inc, "--split-parts", "16", "-O", "3", "--cache-dir", cache_dir])
      c3 = parse_cache.call(o3)
      if !st3.success? || !c3 || c3[2] != 1 || c3[0] != c1[1] - 1
        inc_ok = false; inc_err = "1-file edit cache mismatch: st=#{st3.exitstatus} cache=#{c3.inspect}\n#{o3}\n#{e3}"
      else
        ro3, re3, rst3 = run_inc_pb.call
        unless rst3.success? && ro3 == "11|8|hola:v|tag:7\n"
          inc_ok = false; inc_err = "1-file edit run mismatch: got=#{ro3.inspect} err=#{re3}"
        end
      end
    end

    # 4. Cross-part arity change in IncB.double(x, y = 10) -> auto-invalidates caller & callee, untouched parts still hit!
    if inc_ok
      File.write(fb, "module IncB\n  def self.double(x, y = 10); x * 2 + y; end\nend\n")
      o4, e4, st4 = run_compile(["--patch-bundle", *files, "-o", pb_inc, "--split-parts", "16", "-O", "3", "--cache-dir", cache_dir])
      c4 = parse_cache.call(o4)
      if !st4.success? || !c4 || c4[2] < 1 || c4[0] < 1
        inc_ok = false; inc_err = "arity change cache mismatch: st=#{st4.exitstatus} cache=#{c4.inspect}\n#{o4}\n#{e4}"
      else
        ro4, re4, rst4 = run_inc_pb.call
        unless rst4.success? && ro4 == "21|18|hola:v|tag:7\n"
          inc_ok = false; inc_err = "arity change run mismatch: got=#{ro4.inspect} err=#{re4}"
        end
      end
    end

    # An external gem's paths and crates must survive edits to the app root.
    gem_root = File.join(dir, "external gem")
    FileUtils.mkdir_p(File.join(gem_root, "lib"))
    gem_file = File.join(gem_root, "lib", "location.rb")
    File.write(gem_file, "class GemLocation; def self.rubun_cold_path_probe; n = 0; while n < 2; n += 1; end; __FILE__; end; end\n")
    gem_bundle = File.join(inc_dir, "gem_patch.#{RbConfig::CONFIG.fetch('DLEXT')}")
    args = ["--patch-bundle", "--root", inc_dir, "--gem-group", "external@1.0=#{gem_root}",
            "--cache-dir", cache_dir, fa, "-o", gem_bundle]
    cold, err, st = run_compile(args)
    File.write(fa, "module IncA; def self.changed(x); x + 7; end; end\n")
    warm, warm_err, warm_st = run_compile(args)
    script = <<~RUBY
      require #{gem_bundle.inspect}
      Rubun.activate_aot!
      cold_method = "rubun_cold_path_probe"
      abort "unloaded gem method was interned at boot" if Symbol.all_symbols.any? { |s| s.to_s == cold_method }
      require #{gem_file.inspect}
      location = #{gem_file.inspect}
      abort unless GemLocation.public_send(cold_method) == location && GemLocation.method(cold_method).source_location == [location, 1]
      abort unless RubyVM::InstructionSequence.of(GemLocation.method(cold_method)).nil?
      GC.verify_compaction_references
      GemLocation.define_singleton_method(cold_method) { :replacement }
      abort unless GemLocation.public_send(cold_method) == :replacement
    RUBY
    _, runtime_err, run_st = Open3.capture3(RUBY_BIN, "--disable-yjit", "-e", script)
    if st.success? && warm_st.success? && run_st.success? &&
       cold.include?("gem hits=0/1") && warm.include?("app hits=0/1 | gem hits=1/1")
      puts "[PASS] gem_group_incremental_and_late_require"
      passed += 1
    else
      warn "[FAIL] gem_group_incremental_and_late_require\n#{cold}#{warm}#{err}#{warm_err}#{runtime_err}"
      failed += 1
    end

    # 5. Standalone mode with cross-part require_relative & --cache-dir
    if inc_ok
      st_entry = File.join(inc_dir, "st_entry.rb")
      st_lib = File.join(inc_dir, "st_lib.rb")
      st_bin = File.join(inc_dir, "st_bin")
      File.write(st_lib, "def helper_val(x); x + 100; end\n")
      File.write(st_entry, "require_relative 'st_lib'\nputs helper_val(23)\n")
      os1, es1, sts1 = run_compile([st_entry, "-o", st_bin, "--split-parts", "16", "-O", "3", "--cache-dir", cache_dir])
      cs1 = parse_cache.call(os1)
      os2, es2, sts2 = run_compile([st_entry, "-o", st_bin, "--split-parts", "16", "-O", "3", "--cache-dir", cache_dir])
      cs2 = parse_cache.call(os2)
      ro_st, re_st, rst_st = Open3.capture3(st_bin)
      if !sts1.success? || !sts2.success? || !cs1 || !cs2 || cs2[2] != 0 || !rst_st.success? || ro_st != "123\n"
        inc_ok = false; inc_err = "standalone cache mismatch: c1=#{cs1.inspect} c2=#{cs2.inspect} out=#{ro_st.inspect} err=#{es1}#{es2}#{re_st}"
      end
    end

    if inc_ok
      puts "[PASS] regression_incremental_cache_dir_o3 (cold/warm/1-file-edit/cross-part-arity/standalone)"
      passed += 1
    else
      warn "[FAIL] regression_incremental_cache_dir_o3: #{inc_err}"
      failed += 1
    end

    # 6. Frame-local $~ / $1 backref isolation across AOT regex methods (RubunBackrefGuard)
    br_file = File.join(inc_dir, "backref_guard.rb")
    br_bundle = File.join(inc_dir, "backref_guard.#{RbConfig::CONFIG.fetch('DLEXT')}")
    File.write(br_file, <<~'RUBY')
      module BackrefGuardTarget
        def self.inner_regex(s)
          i = 0
          out = s
          while i < 2
            out = out.gsub(/([0-9]+)/, "X")
            i += 1
          end
          out
        end

        def self.aot_outer(s)
          i = 0
          while i < 2
            i += 1
          end
          if s =~ /prefix-(\w+)-(\d+)/
            a = $1
            b = $2
            _ = inner_regex("abc-999-def")
            [a, b, $1, $2]
          end
        end

        def self.aot_gsub_block(s)
          i = 0
          while i < 2
            i += 1
          end
          s.gsub(/\[(\w+)\]/) do
            captured = $1
            _ = inner_regex("12345")
            "#{captured}:#{$1}"
          end
        end
      end
    RUBY
    br_out, br_err, br_st = run_compile(["--patch-bundle", "--root", inc_dir, br_file, "-o", br_bundle])
    br_script = <<~RUBY
      require #{br_file.inspect}
      require #{br_bundle.inspect}
      Rubun.activate_aot!
      abort "inner_regex not AOT" unless RubyVM::InstructionSequence.of(BackrefGuardTarget.method(:inner_regex)).nil?
      abort "aot_outer not AOT" unless RubyVM::InstructionSequence.of(BackrefGuardTarget.method(:aot_outer)).nil?
      # Case 1: Pure Ruby caller $1 must survive AOT callee running regex
      "hello-world-42" =~ /hello-(\\w+)-(\\d+)/
      BackrefGuardTarget.inner_regex("noise-777")
      abort "ruby caller $1 clobbered: \#{$1.inspect} \#{$2.inspect}" unless $1 == "world" && $2 == "42"
      # Case 2: AOT caller $1/$2 must survive AOT callee running regex
      res = BackrefGuardTarget.aot_outer("prefix-alpha-99")
      abort "aot_outer clobbered: \#{res.inspect}" unless res == ["alpha", "99", "alpha", "99"]
      # Case 3: gsub block reading $1 while calling AOT regex helper
      res2 = BackrefGuardTarget.aot_gsub_block("a [foo] b [bar]")
      abort "aot_gsub_block clobbered: \#{res2.inspect}" unless res2 == "a foo:foo b bar:bar"
      GC.verify_compaction_references
    RUBY
    _, br_run_err, br_run_st = Open3.capture3(RUBY_BIN, "--disable-yjit", "-e", br_script)
    if br_st.success? && br_run_st.success?
      puts "[PASS] regression_backref_guard_frame_isolation"
      passed += 1
    else
      warn "[FAIL] regression_backref_guard_frame_isolation\n#{br_out}#{br_err}#{br_run_err}"
      failed += 1
    end

    # 7. Ruby 4.1+ RObject extended imemo_fields (> 30 ivars), frozen shape cache, GC.compact & 4.1 syntax
    r41_file = File.join(inc_dir, "ruby41_compat.rb")
    r41_bundle = File.join(inc_dir, "ruby41_compat.#{RbConfig::CONFIG.fetch('DLEXT')}")
    r41_syntax = if RUBY_VERSION >= "4.1"
      <<~'RUBY'
        def self.trailing_comma_sum(a, b,)
          i = 0
          acc = 0
          while i < 3
            acc += a + b
            i += 1
          end
          acc
        end

        def self.no_block_method(x, &nil)
          x * 2
        end
      RUBY
    else
      ""
    end
    File.write(r41_file, <<~RUBY)
      class R41BigIvarBox
        def initialize
          @v01 = 1; @v02 = 2; @v03 = 3; @v04 = 4; @v05 = 5
          @v06 = 6; @v07 = 7; @v08 = 8; @v09 = 9; @v10 = 10
          @v11 = 11; @v12 = 12; @v13 = 13; @v14 = 14; @v15 = 15
          @v16 = 16; @v17 = 17; @v18 = 18; @v19 = 19; @v20 = 20
          @v21 = 21; @v22 = 22; @v23 = 23; @v24 = 24; @v25 = 25
          @v26 = 26; @v27 = 27; @v28 = 28; @v29 = 29; @v30 = 30
          @v31 = 31; @v32 = 32; @v33 = 33; @v34 = 34; @v35 = 35
          @v36 = 36
        end

        def sum_and_bump(delta)
          i = 0
          s = 0
          while i < 2
            s += @v01 + @v18 + @v36
            @v01 = @v01 + delta
            @v36 = @v36 + delta
            i += 1
          end
          s
        end

        def read_ends
          i = 0
          r = 0
          while i < 2
            r = @v01 + @v36
            i += 1
          end
          r
        end

        #{r41_syntax}
      end
    RUBY
    r41_out, r41_err, r41_st = run_compile(["--patch-bundle", "--root", inc_dir, r41_file, "-o", r41_bundle])
    r41_script = <<~RUBY
      require #{r41_file.inspect}
      require #{r41_bundle.inspect}
      Rubun.activate_aot!
      abort "sum_and_bump not AOT" unless RubyVM::InstructionSequence.of(R41BigIvarBox.instance_method(:sum_and_bump)).nil?
      abort "read_ends not AOT" unless RubyVM::InstructionSequence.of(R41BigIvarBox.instance_method(:read_ends)).nil?
      box = R41BigIvarBox.new
      # Warm shape cache on extended imemo_fields RObject, then write young Strings under GC.compact
      first_sum = box.sum_and_bump(1)
      abort "bad first_sum=\#{first_sum}" unless first_sum == (1 + 18 + 36) + (2 + 18 + 37)
      GC.verify_compaction_references(expand_heap: true, toward: :empty)
      abort "bad post-compact read_ends=\#{box.read_ends}" unless box.read_ends == (3 + 38)
      # Frozen extended RObject must still read ivars through shape cache cleanly
      fbox = R41BigIvarBox.new.freeze
      abort "bad frozen read_ends=\#{fbox.read_ends}" unless fbox.read_ends == 37
      abort "bad frozen read_ends 2=\#{fbox.read_ends}" unless fbox.read_ends == 37
      if RUBY_VERSION >= "4.1"
        abort "trailing_comma_sum not AOT" unless RubyVM::InstructionSequence.of(R41BigIvarBox.method(:trailing_comma_sum)).nil?
        abort "trailing_comma_sum wrong" unless R41BigIvarBox.trailing_comma_sum(3, 4) == 21
        abort "no_block_method wrong" unless R41BigIvarBox.no_block_method(5) == 10
        rejected = false
        begin
          R41BigIvarBox.no_block_method(5) { :nope }
        rescue ArgumentError
          rejected = true
        end
        abort "no_block_method failed to reject block" unless rejected
      end
    RUBY
    _, r41_run_err, r41_run_st = Open3.capture3(RUBY_BIN, "--disable-yjit", "-e", r41_script)
    if r41_st.success? && r41_run_st.success?
      puts "[PASS] regression_ruby41_robject_imemo_frozen_and_syntax"
      passed += 1
    else
      warn "[FAIL] regression_ruby41_robject_imemo_frozen_and_syntax\n#{r41_out}#{r41_err}#{r41_run_err}"
      failed += 1
    end
  end
end

puts "\nSummary: #{passed} passed, #{failed} failed"
exit(failed == 0 ? 0 : 1)
