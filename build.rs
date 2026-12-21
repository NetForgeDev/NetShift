#[cfg(windows)]
#[path = "src/ui/icon.rs"]
mod icon;

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=src/ui/icon.rs");
    println!("cargo:rerun-if-changed=ui");

    let slint_cfg = slint_build::CompilerConfiguration::new().with_style("fluent".into());
    slint_build::compile_with_config("ui/main.slint", slint_cfg)
        .expect("failed to compile Slint UI");

    #[cfg(windows)]
    if std::env::var_os("CARGO_CFG_WINDOWS").is_some() {
        use std::path::Path;

        let ico_path = Path::new("assets/netshift.ico");
        if !ico_path.exists() {
            icon::write_ico(ico_path).expect("failed to generate assets/netshift.ico");
        }
        println!("cargo:rerun-if-changed=assets/netshift.ico");

        let is_release = std::env::var("PROFILE").as_deref() == Ok("release");
        let level = if is_release {
            "requireAdministrator"
        } else {
            "asInvoker"
        };
        let manifest = format!(
            r#"<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0" xmlns:asmv3="urn:schemas-microsoft-com:asm.v3">
  <trustInfo xmlns="urn:schemas-microsoft-com:asm.v3">
    <security><requestedPrivileges><requestedExecutionLevel level="{level}" uiAccess="false"/></requestedPrivileges></security>
  </trustInfo>
  <asmv3:application><asmv3:windowsSettings>
    <dpiAware xmlns="http://schemas.microsoft.com/SMI/2005/WindowsSettings">true/pm</dpiAware>
    <dpiAwareness xmlns="http://schemas.microsoft.com/SMI/2016/WindowsSettings">PerMonitorV2</dpiAwareness>
  </asmv3:windowsSettings></asmv3:application>
</assembly>"#
        );

        let mut res = winresource::WindowsResource::new();
        res.set_icon("assets/netshift.ico")
            .set("ProductName", "NetShift")
            .set("CompanyName", "NetForgeDev")
            .set("LegalCopyright", "Copyright (c) 2026 NetForgeDev (GPL-3.0)")
            .set(
                "FileDescription",
                "NetShift Network Profile & Encrypted DNS Manager",
            )
            .set_manifest(&manifest);
        res.compile().expect("failed to compile Windows resources");
    }
}
