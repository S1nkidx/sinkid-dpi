//! Minimal `dlltool` for the windows-gnu toolchain: rustc only needs "-D x.dll -d x.def -l x.lib".
//! The one bundled with Rust also wants an external assembler, which is not shipped.
use implib::{Flavor, ImportLibrary, MachineType};
use std::hash::{Hash, Hasher};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().collect();
    let value = |flag: &str| args.iter().position(|a| a == flag).and_then(|i| args.get(i + 1));
    let dll = value("-D").ok_or("missing -D")?;
    let path = value("-l").ok_or("missing -l")?;
    let mut def = std::fs::read_to_string(value("-d").ok_or("missing -d")?)?;
    if !def.contains("LIBRARY") {
        def = format!("LIBRARY \"{dll}\"\n{def}");
    }
    let lib = ImportLibrary::new(&def, MachineType::AMD64, Flavor::Gnu)?;
    let mut out = std::io::Cursor::new(Vec::new());
    lib.write_to(&mut out)?;
    let mut out = out.into_inner();

    // Several crates import from the same DLL. If their libraries share the head/tail symbols, ld
    // keeps only one descriptor and the other tables are never filled in, so make them unique.
    let mut h = std::collections::hash_map::DefaultHasher::new();
    path.hash(&mut h);
    let mut n = h.finish();
    let tag: String = (0..4)
        .map(|_| {
            let c = b"abcdefghijklmnopqrstuvwxyz0123456789"[(n % 36) as usize] as char;
            n /= 36;
            c
        })
        .collect();
    let base = dll.replace('.', "_");
    replace(&mut out, format!("_head_{base}").as_bytes(), format!("_{tag}_{base}").as_bytes());
    replace(&mut out, format!("{base}_iname").as_bytes(), format!("{base}_{tag}n").as_bytes());
    std::fs::write(path, out)?;
    Ok(())
}

fn replace(data: &mut [u8], from: &[u8], to: &[u8]) {
    assert_eq!(from.len(), to.len());
    let mut i = 0;
    while i + from.len() <= data.len() {
        if &data[i..i + from.len()] == from {
            data[i..i + from.len()].copy_from_slice(to);
            i += from.len();
        } else {
            i += 1;
        }
    }
}
