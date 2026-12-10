use anyhow::Context;
use std::{
    env,
    path::{Path, PathBuf},
    process::Command,
};

fn user_correlation_define() -> Option<&'static str> {
    env::var("CARGO_FEATURE_USER_CORRELATION")
        .is_ok()
        .then_some("-DFACT_USER_CORRELATION")
}

fn compile_bpf(out_dir: &Path) -> anyhow::Result<()> {
    let target_arch = format!("-D__TARGET_ARCH_{}", env::var("CARGO_CFG_TARGET_ARCH")?);
    let base_args = [
        "-target",
        "bpf",
        "-O2",
        "-g",
        "-c",
        "-Wall",
        "-Werror",
        &target_arch,
    ];
    let extra_arg = user_correlation_define();

    for name in ["main", "checks"] {
        let obj = match out_dir
            .join(format!("{name}.o"))
            .into_os_string()
            .into_string()
        {
            Ok(s) => s,
            Err(os_string) => anyhow::bail!("Failed to convert path to string {:?}", os_string),
        };

        match Command::new("clang")
            .args(base_args)
            .args(extra_arg)
            .arg(format!("src/bpf/{name}.c"))
            .args(["-o", &obj])
            .status()
        {
            Ok(status) => {
                if !status.success() {
                    anyhow::bail!("Failed to compile eBPF. See stderr for details.");
                }
            }
            Err(e) => anyhow::bail!("Failed to execute clang: {}", e),
        }
    }
    Ok(())
}

fn generate_bindings(out_dir: &Path) -> anyhow::Result<()> {
    let mut builder = bindgen::Builder::default()
        .header("src/bpf/types.h")
        .derive_default(true)
        .parse_callbacks(Box::new(bindgen::CargoCallbacks::new()))
        .default_enum_style(bindgen::EnumVariation::NewType {
            is_bitfield: false,
            is_global: false,
        });
    if let Some(arg) = user_correlation_define() {
        builder = builder.clang_arg(arg);
    }
    let bindings = builder.generate().context("Failed to generate bindings")?;
    bindings
        .write_to_file(out_dir.join("bindings.rs"))
        .context("Failed to write bindings")
}

fn main() -> anyhow::Result<()> {
    println!("cargo::rerun-if-changed=src/bpf/");
    let out_dir: PathBuf = env::var("OUT_DIR")
        .context("Failed to interpret OUT_DIR environment variable")?
        .into();
    compile_bpf(&out_dir).context("Failed to compile eBPF")?;
    generate_bindings(&out_dir)
}
