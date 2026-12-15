#[path = "../../build_support/easytier_native.rs"]
mod easytier_native;

use std::path::{Path, PathBuf};

fn main() {
    easytier_native::configure();
    emit_helper_fingerprint();
}

fn collect_rs_files(
    manifest_dir: &Path,
    dir: &Path,
    dirs: &mut Vec<String>,
    files: &mut Vec<(String, PathBuf)>,
) {
    let rel_dir = dir
        .strip_prefix(manifest_dir)
        .expect("helper directory under manifest")
        .to_string_lossy()
        .replace('\\', "/");
    dirs.push(rel_dir);

    let mut entries: Vec<_> = std::fs::read_dir(dir)
        .unwrap_or_else(|e| panic!("failed to read {}: {e}", dir.display()))
        .map(|entry| {
            entry.unwrap_or_else(|e| panic!("failed to read entry in {}: {e}", dir.display()))
        })
        .collect();
    entries.sort_by_key(|entry| entry.file_name());

    for entry in entries {
        let path = entry.path();
        if path.is_dir() {
            collect_rs_files(manifest_dir, &path, dirs, files);
        } else if path.extension().and_then(|s| s.to_str()) == Some("rs") {
            let rel = path
                .strip_prefix(manifest_dir)
                .expect("helper source file under manifest")
                .to_string_lossy()
                .replace('\\', "/");
            files.push((rel, path));
        }
    }
}

fn fnv1a_update(hash: &mut u64, bytes: &[u8]) {
    const FNV_PRIME: u64 = 0x0000_0100_0000_01b3;
    for &byte in bytes {
        *hash ^= u64::from(byte);
        *hash = hash.wrapping_mul(FNV_PRIME);
    }
}

fn emit_helper_fingerprint() {
    let manifest_dir =
        PathBuf::from(std::env::var_os("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"));
    println!("cargo:rerun-if-changed=build.rs");

    let mut dirs = Vec::new();
    let mut files = Vec::new();
    for rel_dir in ["src/mesh", "src/system"] {
        collect_rs_files(
            &manifest_dir,
            &manifest_dir.join(rel_dir),
            &mut dirs,
            &mut files,
        );
    }
    for rel_file in ["src/adapters/singbox.rs", "src/core/job.rs", "src/paths.rs"] {
        files.push((rel_file.to_owned(), manifest_dir.join(rel_file)));
    }

    dirs.sort();
    for rel_dir in dirs {
        println!("cargo:rerun-if-changed={rel_dir}");
    }

    files.sort_by(|a, b| a.0.cmp(&b.0));

    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for (rel_path, abs_path) in files {
        println!("cargo:rerun-if-changed={rel_path}");
        let bytes = std::fs::read(&abs_path)
            .unwrap_or_else(|e| panic!("failed to read {}: {e}", abs_path.display()));
        fnv1a_update(&mut hash, rel_path.as_bytes());
        fnv1a_update(&mut hash, &[0]);
        for i in 0..bytes.len() {
            if bytes[i] == b'\r' && bytes.get(i + 1) == Some(&b'\n') {
                continue;
            }
            fnv1a_update(&mut hash, &[bytes[i]]);
        }
        fnv1a_update(&mut hash, &[0xff]);
    }

    println!("cargo:rustc-env=XROSE_HELPER_FINGERPRINT={hash:016x}");
}
