fn main() {
    println!("cargo:rerun-if-env-changed=PROFILE");
    println!("cargo:rerun-if-changed=windows-app-manifest.xml");

    // 仅在 release 构建嵌入 requireAdministrator 清单：
    // - 正式发布的 exe / 安装包启动时由 Windows 原生拉起 UAC 提权，打开即管理员模式；
    // - debug 构建（cargo test / tauri dev）保留默认清单，避免 tauri-build 将资源
    //   链接进测试二进制导致非提权终端触发 OS Error 740 (ERROR_ELEVATION_REQUIRED)。
    if std::env::var("PROFILE").as_deref() == Ok("release") {
        let windows = tauri_build::WindowsAttributes::new()
            .app_manifest(include_str!("windows-app-manifest.xml"));
        let attrs = tauri_build::Attributes::new().windows_attributes(windows);
        tauri_build::try_build(attrs).expect("failed to run tauri build script");
    } else {
        tauri_build::build();
    }
}
