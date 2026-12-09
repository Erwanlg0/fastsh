use std::env;
use std::fs;
use std::path::PathBuf;

fn push_res_header(buf: &mut Vec<u8>, res_type: u16, res_name: u16, data_size: u32) {
    buf.extend_from_slice(&data_size.to_le_bytes());
    buf.extend_from_slice(&32u32.to_le_bytes()); // HeaderSize (two 16-bit ordinal IDs -> 32 bytes)
    buf.extend_from_slice(&0xFFFFu16.to_le_bytes());
    buf.extend_from_slice(&res_type.to_le_bytes());
    buf.extend_from_slice(&0xFFFFu16.to_le_bytes());
    buf.extend_from_slice(&res_name.to_le_bytes());
    buf.extend_from_slice(&0u32.to_le_bytes()); // DataVersion
    buf.extend_from_slice(&0x1030u16.to_le_bytes()); // MemoryFlags: MOVEABLE | PURE
    buf.extend_from_slice(&0x0409u16.to_le_bytes()); // LanguageId: en-US
    buf.extend_from_slice(&0u32.to_le_bytes()); // Version
    buf.extend_from_slice(&0u32.to_le_bytes()); // Characteristics
}

fn pad4(buf: &mut Vec<u8>) {
    while !buf.len().is_multiple_of(4) {
        buf.push(0);
    }
}

fn push_utf16_z(buf: &mut Vec<u8>, s: &str) {
    for unit in s.encode_utf16() {
        buf.extend_from_slice(&unit.to_le_bytes());
    }
    buf.extend_from_slice(&0u16.to_le_bytes());
}

fn patch_u16_len(buf: &mut [u8], start: usize) {
    let len = u16::try_from(buf.len() - start).expect("VS_VERSION_INFO block exceeds u16::MAX");
    buf[start..start + 2].copy_from_slice(&len.to_le_bytes());
}

fn push_version_string(buf: &mut Vec<u8>, key: &str, value: &str) {
    let start = buf.len();
    buf.extend_from_slice(&0u16.to_le_bytes()); // wLength (patched below)
    let value_words =
        u16::try_from(value.encode_utf16().count() + 1).expect("version string too long");
    buf.extend_from_slice(&value_words.to_le_bytes()); // wValueLength (in UTF-16 code units incl. NUL)
    buf.extend_from_slice(&1u16.to_le_bytes()); // wType = 1 (text)
    push_utf16_z(buf, key);
    pad4(buf);
    push_utf16_z(buf, value);
    patch_u16_len(buf, start);
}

fn build_manifest(major: u16, minor: u16, patch: u16, manifest_arch: &str) -> Vec<u8> {
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\n\
<assembly xmlns=\"urn:schemas-microsoft-com:asm.v1\" manifestVersion=\"1.0\" xmlns:asmv3=\"urn:schemas-microsoft-com:asm.v3\">\n\
  <assemblyIdentity version=\"{major}.{minor}.{patch}.0\" processorArchitecture=\"{manifest_arch}\" name=\"fastsh\" type=\"win32\"/>\n\
  <trustInfo xmlns=\"urn:schemas-microsoft-com:asm.v3\">\n\
    <security>\n\
      <requestedPrivileges>\n\
        <requestedExecutionLevel level=\"asInvoker\" uiAccess=\"false\"/>\n\
      </requestedPrivileges>\n\
    </security>\n\
  </trustInfo>\n\
  <asmv3:application>\n\
    <asmv3:windowsSettings xmlns=\"http://schemas.microsoft.com/SMI/2016/WindowsSettings\">\n\
      <longPathAware>true</longPathAware>\n\
    </asmv3:windowsSettings>\n\
  </asmv3:application>\n\
</assembly>\n"
    )
    .into_bytes()
}

fn build_version_info(
    major: u16,
    minor: u16,
    patch: u16,
    pkg_version: &str,
    product_name: &str,
    description: &str,
) -> Vec<u8> {
    let mut buf = Vec::with_capacity(512);

    // VS_VERSIONINFO root block
    let root_start = buf.len();
    buf.extend_from_slice(&0u16.to_le_bytes()); // wLength
    buf.extend_from_slice(&52u16.to_le_bytes()); // wValueLength = sizeof(VS_FIXEDFILEINFO)
    buf.extend_from_slice(&0u16.to_le_bytes()); // wType = 0 (binary)
    push_utf16_z(&mut buf, "VS_VERSION_INFO");
    pad4(&mut buf);

    // VS_FIXEDFILEINFO (52 bytes)
    let ver_ms = ((major as u32) << 16) | (minor as u32);
    let ver_ls = (patch as u32) << 16;
    buf.extend_from_slice(&0xFEEF_04BDu32.to_le_bytes()); // dwSignature
    buf.extend_from_slice(&0x0001_0000u32.to_le_bytes()); // dwStrucVersion
    buf.extend_from_slice(&ver_ms.to_le_bytes()); // dwFileVersionMS
    buf.extend_from_slice(&ver_ls.to_le_bytes()); // dwFileVersionLS
    buf.extend_from_slice(&ver_ms.to_le_bytes()); // dwProductVersionMS
    buf.extend_from_slice(&ver_ls.to_le_bytes()); // dwProductVersionLS
    buf.extend_from_slice(&0x0000_003Fu32.to_le_bytes()); // dwFileFlagsMask (VS_FFI_FILEFLAGSMASK)
    buf.extend_from_slice(&0x0000_0000u32.to_le_bytes()); // dwFileFlags
    buf.extend_from_slice(&0x0004_0004u32.to_le_bytes()); // dwFileOS (VOS_NT_WINDOWS32)
    buf.extend_from_slice(&0x0000_0001u32.to_le_bytes()); // dwFileType (VFT_APP)
    buf.extend_from_slice(&0x0000_0000u32.to_le_bytes()); // dwFileSubtype
    buf.extend_from_slice(&0x0000_0000u32.to_le_bytes()); // dwFileDateMS
    buf.extend_from_slice(&0x0000_0000u32.to_le_bytes()); // dwFileDateLS
    pad4(&mut buf);

    // StringFileInfo block
    let sfi_start = buf.len();
    buf.extend_from_slice(&0u16.to_le_bytes()); // wLength
    buf.extend_from_slice(&0u16.to_le_bytes()); // wValueLength
    buf.extend_from_slice(&1u16.to_le_bytes()); // wType = 1 (text)
    push_utf16_z(&mut buf, "StringFileInfo");
    pad4(&mut buf);

    // StringTable block (en-US / Unicode 1200)
    let st_start = buf.len();
    buf.extend_from_slice(&0u16.to_le_bytes()); // wLength
    buf.extend_from_slice(&0u16.to_le_bytes()); // wValueLength
    buf.extend_from_slice(&1u16.to_le_bytes()); // wType = 1 (text)
    push_utf16_z(&mut buf, "040904b0");
    pad4(&mut buf);

    let entries = [
        ("FileDescription", description),
        ("FileVersion", pkg_version),
        ("InternalName", product_name),
        ("OriginalFilename", "fastsh.exe"),
        ("ProductName", product_name),
        ("ProductVersion", pkg_version),
    ];
    for (idx, (k, v)) in entries.iter().enumerate() {
        if idx > 0 {
            pad4(&mut buf);
        }
        push_version_string(&mut buf, k, v);
    }

    patch_u16_len(&mut buf, st_start);
    patch_u16_len(&mut buf, sfi_start);
    pad4(&mut buf);

    // VarFileInfo block
    let vfi_start = buf.len();
    buf.extend_from_slice(&0u16.to_le_bytes()); // wLength
    buf.extend_from_slice(&0u16.to_le_bytes()); // wValueLength
    buf.extend_from_slice(&1u16.to_le_bytes()); // wType = 1 (text)
    push_utf16_z(&mut buf, "VarFileInfo");
    pad4(&mut buf);

    // Var Translation block (0x0409, 0x04B0)
    let var_start = buf.len();
    buf.extend_from_slice(&0u16.to_le_bytes()); // wLength
    buf.extend_from_slice(&4u16.to_le_bytes()); // wValueLength = 4 bytes
    buf.extend_from_slice(&0u16.to_le_bytes()); // wType = 0 (binary)
    push_utf16_z(&mut buf, "Translation");
    pad4(&mut buf);
    buf.extend_from_slice(&0x0409u16.to_le_bytes());
    buf.extend_from_slice(&0x04B0u16.to_le_bytes());

    patch_u16_len(&mut buf, var_start);
    patch_u16_len(&mut buf, vfi_start);
    patch_u16_len(&mut buf, root_start);

    buf
}

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=Cargo.toml");
    println!("cargo:rerun-if-changed=assets/fastsh.ico");

    let target_os = env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    let target_env = env::var("CARGO_CFG_TARGET_ENV").unwrap_or_default();
    if target_os != "windows" || target_env != "msvc" {
        return;
    }

    let ico = fs::read("assets/fastsh.ico").expect("failed to read assets/fastsh.ico");
    assert!(ico.len() >= 6, "assets/fastsh.ico too small");
    let count = u16::from_le_bytes([ico[4], ico[5]]) as usize;
    assert!(count > 0 && ico.len() >= 6 + count * 16, "invalid ICO header");

    let mut res = Vec::new();
    // Standard 32-byte empty Win32 .res sentinel header
    res.extend_from_slice(&[
        0x00, 0x00, 0x00, 0x00, 0x20, 0x00, 0x00, 0x00, 0xFF, 0xFF, 0x00, 0x00, 0xFF, 0xFF, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00,
    ]);

    let mut group_dir = Vec::with_capacity(6 + count * 14);
    group_dir.extend_from_slice(&ico[0..6]);

    for idx in 0..count {
        let base = 6 + idx * 16;
        let data_size = u32::from_le_bytes([
            ico[base + 8],
            ico[base + 9],
            ico[base + 10],
            ico[base + 11],
        ]);
        let offset = u32::from_le_bytes([
            ico[base + 12],
            ico[base + 13],
            ico[base + 14],
            ico[base + 15],
        ]) as usize;
        let end = offset
            .checked_add(data_size as usize)
            .expect("ICO entry offset overflow");
        assert!(end <= ico.len(), "ICO entry out of bounds");

        let icon_id = (idx + 1) as u16;
        // RT_ICON = 3
        push_res_header(&mut res, 3, icon_id, data_size);
        res.extend_from_slice(&ico[offset..end]);
        pad4(&mut res);

        // GRPICONDIRENTRY (14 bytes: first 12 bytes from ICONDIRENTRY + u16 nId)
        group_dir.extend_from_slice(&ico[base..base + 12]);
        group_dir.extend_from_slice(&icon_id.to_le_bytes());
    }

    // RT_GROUP_ICON = 14, resource ID = 1
    push_res_header(&mut res, 14, 1, group_dir.len() as u32);
    res.extend_from_slice(&group_dir);
    pad4(&mut res);

    let major: u16 = env::var("CARGO_PKG_VERSION_MAJOR")
        .unwrap_or_else(|_| "0".to_string())
        .parse()
        .expect("invalid CARGO_PKG_VERSION_MAJOR");
    let minor: u16 = env::var("CARGO_PKG_VERSION_MINOR")
        .unwrap_or_else(|_| "0".to_string())
        .parse()
        .expect("invalid CARGO_PKG_VERSION_MINOR");
    let patch: u16 = env::var("CARGO_PKG_VERSION_PATCH")
        .unwrap_or_else(|_| "0".to_string())
        .parse()
        .expect("invalid CARGO_PKG_VERSION_PATCH");
    let pkg_version = env::var("CARGO_PKG_VERSION").unwrap_or_else(|_| format!("{major}.{minor}.{patch}"));
    let pkg_name = env::var("CARGO_PKG_NAME").unwrap_or_else(|_| "fastsh".to_string());
    let pkg_desc = env::var("CARGO_PKG_DESCRIPTION")
        .unwrap_or_else(|_| "Fast native Windows 10/11 command runner, web distiller, and MCP server".to_string());

    // RT_MANIFEST = 24, resource ID = 1
    let target_arch = env::var("CARGO_CFG_TARGET_ARCH").unwrap_or_default();
    let manifest_arch = match target_arch.as_str() {
        "aarch64" => "arm64",
        "x86" => "x86",
        _ => "amd64",
    };
    let manifest = build_manifest(major, minor, patch, manifest_arch);
    push_res_header(&mut res, 24, 1, manifest.len() as u32);
    res.extend_from_slice(&manifest);
    pad4(&mut res);

    // RT_VERSION = 16, resource ID = 1
    let version_info = build_version_info(major, minor, patch, &pkg_version, &pkg_name, &pkg_desc);
    push_res_header(&mut res, 16, 1, version_info.len() as u32);
    res.extend_from_slice(&version_info);
    pad4(&mut res);

    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR not set"));
    let res_path = out_dir.join("fastsh.res");
    fs::write(&res_path, res).expect("failed to write fastsh.res");
    println!("cargo:rustc-link-arg-bins={}", res_path.display());
    // Reserve an 8 MiB stack on the Windows main thread (default is 1 MiB; committed lazily
    // by the OS) so CLI runs match the Tokio worker stack budget.
    println!("cargo:rustc-link-arg-bins=/STACK:8388608");
}
