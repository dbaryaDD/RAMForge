use std::path::PathBuf;
use std::process::Command;

#[cfg(target_os = "windows")]
fn find_rc_exe() -> Option<PathBuf> {
    let kits_bin = PathBuf::from(r"C:\Program Files (x86)\Windows Kits\10\bin");
    if let Ok(entries) = std::fs::read_dir(kits_bin) {
        let mut candidates: Vec<PathBuf> = entries
            .flatten()
            .map(|e| e.path().join("x64").join("rc.exe"))
            .filter(|p| p.is_file())
            .collect();
        candidates.sort();
        if let Some(latest) = candidates.pop() {
            return Some(latest);
        }
    }
    Some(PathBuf::from("rc.exe"))
}

fn main() {
    println!("cargo:rerun-if-changed=assets/ramforge.ico");
    println!("cargo:rerun-if-changed=assets/ramforge.rc");

    #[cfg(target_os = "windows")]
    {
        if let (Ok(out_dir), Some(rc_exe)) = (std::env::var("OUT_DIR"), find_rc_exe()) {
            let res_path = PathBuf::from(&out_dir).join("ramforge.res");
            let status = Command::new(rc_exe)
                .args(["/nologo", "/fo"])
                .arg(&res_path)
                .arg("assets/ramforge.rc")
                .status();
            if let Ok(st) = status
                && st.success()
                && res_path.is_file()
            {
                println!(
                    "cargo:rustc-link-arg-bin=ramforge={}",
                    res_path.display()
                );
            }
        }

        if std::env::var("PROFILE").as_deref() == Ok("release") {
            println!("cargo:rustc-link-arg-bin=ramforge=/MANIFEST:EMBED");
            println!(
                "cargo:rustc-link-arg-bin=ramforge=/MANIFESTUAC:level='requireAdministrator' uiAccess='false'"
            );
        }
    }
}
