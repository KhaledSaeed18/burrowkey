//! Compiles `swift/shim.swift` into a static library and links it.
//!
//! Static, not a dylib: the shim then lives inside the final binary, so a
//! CLI installs as a single file. The Swift runtime is not linked in; it
//! ships with macOS (`/usr/lib/swift`, ABI-stable since 10.14.4) and is
//! found by absolute install name, so no rpath is needed. A dylib would need
//! an rpath in the final binary, which a library crate cannot add
//! (`cargo:rustc-link-arg` does not reach dependents).
//!
//! On any target other than macOS this does nothing and the crate is empty.

use std::env;
use std::path::{Path, PathBuf};
use std::process::Command;

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=swift/shim.swift");
    println!("cargo:rerun-if-env-changed=MACOSX_DEPLOYMENT_TARGET");
    println!("cargo:rerun-if-env-changed=SDKROOT");

    if env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("macos") {
        return;
    }

    let arch = match env::var("CARGO_CFG_TARGET_ARCH").as_deref() {
        Ok("aarch64") => "arm64",
        Ok("x86_64") => "x86_64",
        other => fail(&format!("unsupported macOS architecture {other:?}")),
    };
    // Match the deployment target rustc links the final binary for, so the
    // linker sees no version mismatch. rustc's defaults are 11.0 (arm64) and
    // 10.12 (x86_64); CryptoKit needs 10.15. Newer APIs are guarded with
    // `#available` in the shim.
    let min = env::var("MACOSX_DEPLOYMENT_TARGET")
        .unwrap_or_else(|_| if arch == "arm64" { "11.0" } else { "10.15" }.to_owned());
    let target = format!("{arch}-apple-macosx{min}");

    let sdk = match env::var("SDKROOT") {
        Ok(s) if !s.is_empty() => PathBuf::from(s),
        _ => PathBuf::from(capture("xcrun", &["--sdk", "macosx", "--show-sdk-path"])),
    };
    let swiftc = PathBuf::from(capture("xcrun", &["--sdk", "macosx", "--find", "swiftc"]));

    let out = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR"));
    let lib = out.join("libburrowkey_se_shim.a");
    let status = Command::new(&swiftc)
        .args(["-parse-as-library", "-emit-library", "-static"])
        .args([
            "-module-name",
            "BurrowkeySeShim",
            "-swift-version",
            "5",
            "-O",
        ])
        .args(["-target", &target])
        .arg("-sdk")
        .arg(&sdk)
        .arg("swift/shim.swift")
        .arg("-o")
        .arg(&lib)
        .status()
        .unwrap_or_else(|e| {
            fail(&format!(
                "cannot run swiftc ({e}); install the Xcode command line tools"
            ))
        });
    if !status.success() {
        fail("swiftc failed to compile swift/shim.swift");
    }

    println!("cargo:rustc-link-search=native={}", out.display());
    println!("cargo:rustc-link-lib=static=burrowkey_se_shim");
    // The objects carry autolink entries for the Swift runtime and the
    // frameworks; these are the directories they resolve against: the SDK's
    // stubs of the OS runtime, and the toolchain's back-deployment shims.
    println!(
        "cargo:rustc-link-search=native={}",
        sdk.join("usr/lib/swift").display()
    );
    if let Some(toolchain) = swiftc.parent().and_then(Path::parent) {
        println!(
            "cargo:rustc-link-search=native={}",
            toolchain.join("lib/swift/macosx").display()
        );
    }
    for framework in ["CryptoKit", "LocalAuthentication", "Security", "Foundation"] {
        println!("cargo:rustc-link-lib=framework={framework}");
    }
}

fn capture(program: &str, args: &[&str]) -> String {
    let output = Command::new(program)
        .args(args)
        .output()
        .unwrap_or_else(|e| {
            fail(&format!(
                "cannot run {program} ({e}); install the Xcode command line tools"
            ))
        });
    if !output.status.success() {
        fail(&format!(
            "{program} {} failed: {}",
            args.join(" "),
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }
    String::from_utf8_lossy(&output.stdout).trim().to_owned()
}

fn fail(message: &str) -> ! {
    eprintln!("burrowkey-se build: {message}");
    std::process::exit(1);
}
