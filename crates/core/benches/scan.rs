//! `cargo bench -p strayport-core`: tracks scan time. Don't merge a change
//! that regresses `full_scan` by more than 20% without discussing it.

use criterion::{criterion_group, criterion_main, Criterion};
use std::hint::black_box;
use strayport_core::sys::ProcessSource;
use strayport_core::{Config, Scanner};

fn bench_scan(c: &mut Criterion) {
    let scanner = Scanner::new(&Config::default());
    // Warm the project cache, as a long-running TUI/desktop session would.
    let _ = scanner.scan();

    c.bench_function("listening_sockets", |b| {
        b.iter(|| black_box(scanner.source().listening_sockets()))
    });
    c.bench_function("full_scan", |b| b.iter(|| black_box(scanner.scan())));
}

criterion_group!(benches, bench_scan);
criterion_main!(benches);
