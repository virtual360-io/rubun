# Security Policy

## Experimental Status — Do Not Use in Production

`rubun` is an **experimental, 100% vibecoded research project** created by someone who explicitly does **not** have a compiler engineering background. It has only been tested in internal and synthetic environments.

**Do not run `rubun` in production.**

Because `rubun` generates native Rust/C machine code that interacts directly with CRuby internals (`libruby` C ABI, GC roots, inline caches, and `unsafe` FFI), bugs can cause segmentation faults, memory corruption, or subtle semantic divergences.

## Reporting a Vulnerability

If you discover a security issue in `rubun` (compiler, runtime, Rails gem, or GitHub Actions workflows), please report it privately via **GitHub Security Advisories** on `virtual360-io/rubun` or email `engineering@v360.io`.

Please include:
- A minimal reproduction script or workflow snippet
- Your Ruby, Rust, and OS/CPU versions
- Expected vs. observed behavior
