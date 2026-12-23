// Copyright 2012-2016 The Rust Project Developers. See the COPYRIGHT
// file at the top-level directory of this distribution and at
// http://rust-lang.org/COPYRIGHT.
//
// Licensed under the Apache License, Version 2.0 <LICENSE-APACHE or
// http://www.apache.org/licenses/LICENSE-2.0> or the MIT license
// <LICENSE-MIT or http://opensource.org/licenses/MIT>, at your
// option. This file may not be copied, modified, or distributed
// except according to those terms.

/// Defines a `fn main()` that will run all benchmarks defined by listed functions `$function` and
/// their associated seeds (if present). Seeds are represented as `Option<u64>`. If `None` is
/// given, a random seed will be used. The seeds are used to seed the
/// [`BenchRng`](crate::ctbench::BenchRng) that's passed to each function.
///
/// VENDORED CHANGE: the upstream clap 2.x CLI parser is replaced by a hand-rolled
/// `std::env::args` parser supporting the same three flags (`--filter [BENCH]`,
/// `--continuous [BENCH]`, `--out [FILE]`), eliminating the unmaintained
/// `clap 2.x → ansi_term/atty` transitive chain.
#[macro_export]
macro_rules! ctbench_main_with_seeds {
    ($(($function:path, $seed:expr)),+) => {
        use $crate::macros::__macro_internal::PathBuf;
        use $crate::ctbench::{run_benches_console, BenchName, BenchMetadata, BenchOpts};
        fn main() {
            let mut benches = Vec::new();
            $(
                benches.push(BenchMetadata {
                    name: BenchName(stringify!($function)),
                    seed: $seed,
                    benchfn: $function,
                });
            )+

            // Hand-rolled replacement for the upstream clap 2.x parser.
            // Supported forms: `--filter X` / `--filter=X` (same for
            // `continuous`/`out`); bare `--filter`/`--continuous` act as
            // match-everything filters, mirroring clap's optional-value
            // semantics closely enough for a developer-facing bench tool.
            let mut filter: Option<String> = None;
            let mut continuous = false;
            let mut file_out: Option<PathBuf> = None;
            let argv: Vec<String> = std::env::args().skip(1).collect();
            let mut i = 0usize;
            while i < argv.len() {
                let arg = &argv[i];
                let (flag, inline_val) = match arg.split_once('=') {
                    Some((f, v)) => (f, Some(v.to_string())),
                    None => (arg.as_str(), None),
                };
                i += 1;
                let mut take_val = |i: &mut usize| -> Option<String> {
                    inline_val.clone().or_else(|| {
                        let v = argv.get(*i).cloned();
                        if v.is_some() {
                            *i += 1;
                        }
                        v
                    })
                };
                match flag {
                    "--filter" => {
                        filter = Some(take_val(&mut i).unwrap_or_default());
                    }
                    "--continuous" => {
                        continuous = true;
                        filter = Some(take_val(&mut i).unwrap_or_default());
                    }
                    "--out" => {
                        file_out = take_val(&mut i).map(PathBuf::from);
                    }
                    other => {
                        eprintln!(
                            "vallum-dudect: ignoring unrecognized argument `{other}` \
                             (supported: --filter [BENCH], --continuous [BENCH], --out [FILE])"
                        );
                    }
                }
            }

            let mut test_opts = BenchOpts::default();
            test_opts.filter = filter.filter(|s| !s.is_empty());
            test_opts.continuous = continuous;
            test_opts.file_out = file_out;

            run_benches_console(test_opts, benches).unwrap();
        }
    }
}

/// Defines a `fn main()` that will run all benchmarks defined by listed functions `$function`. The
/// [`BenchRng`](crate::ctbench::BenchRng)s given to each function are randomly seeded.
#[macro_export]
macro_rules! ctbench_main {
    ($($function:path),+) => {
        use $crate::macros::__macro_internal::Option;
        $crate::ctbench_main_with_seeds!($(($function, Option::None)),+);
    }
}

#[doc(hidden)]
pub mod __macro_internal {
    pub use ::std::{option::Option, path::PathBuf};
}
