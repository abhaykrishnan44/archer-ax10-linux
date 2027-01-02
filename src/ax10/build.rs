use std::process::Command;

fn main() {
    println!("cargo:rerun-if-changed=../www");
    for name in ["index.html", "icon.svg", "app.js", "app.css"] {
        println!("cargo:rerun-if-changed=../www/{name}");
    }
    let out = std::env::var("OUT_DIR").expect("OUT_DIR");
    for name in ["app.js", "app.css"] {
        let src = format!("../www/{name}");
        let dst = format!("{out}/{name}.gz");
        let out_res = Command::new("gzip")
            .args(["-9nc", &src])
            .output()
            .expect("gzip failed");
        assert!(out_res.status.success(), "gzip failed for {src}: {}", String::from_utf8_lossy(&out_res.stderr));
        std::fs::write(&dst, out_res.stdout).expect("write gz");
    }
}
