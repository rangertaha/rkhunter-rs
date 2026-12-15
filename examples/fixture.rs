//! Builds a demo image for `rkhunter-rs check --root DIR`: a small system
//! tree, clean or with planted rootkit artifacts and weak settings.
//!
//!     cargo run --example fixture -- /tmp/image clean   # a clean image
//!     cargo run --example fixture -- /tmp/image plant   # plant into it
//!     cargo run --example fixture -- /tmp/image         # both at once

#[path = "../tests/common/mod.rs"]
mod common;

use std::path::Path;

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let (Some(dir), mode) = (args.first(), args.get(1).map(String::as_str)) else {
        eprintln!("usage: fixture DIR [clean|plant]");
        std::process::exit(2);
    };
    let dir = Path::new(dir);
    if mode == Some("plant") {
        common::plant(dir);
        return;
    }
    if dir.exists() {
        eprintln!("{} exists; pick a new directory", dir.display());
        std::process::exit(2);
    }
    std::fs::create_dir_all(dir).expect("create the directory");
    common::clean(dir);
    if mode != Some("clean") {
        common::plant(dir);
    }
}
