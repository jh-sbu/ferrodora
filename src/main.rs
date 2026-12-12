use ferrodora::elf::Elf;
use ferrodora::elf_relocation::{elf_relocations, elf_relr_offsets};
use ferrodora::program::{Format, Program};
use ferrodora::symbol::elf_symbols;
use std::error::Error;
use std::ffi::OsString;
use std::io::{self, Write};
use std::process::ExitCode;

const USAGE: &str = "Usage
  ferrodora info [--raw BASE] FILE
  ferrodora read [--raw BASE] FILE ADDRESS LENGTH
  ferrodora symbols FILE
  ferrodora relocations FILE

Numbers accept decimal and 0x-prefixed hexadecimal.
Read outputs up to 1 MiB as hexadecimal.";
const MAX_READ: usize = 1024 * 1024;

fn number(value: &OsString) -> Result<u64, Box<dyn Error>> {
    let value = value.to_str().ok_or("number is not valid UTF-8")?;
    let parsed = match value
        .strip_prefix("0x")
        .or_else(|| value.strip_prefix("0X"))
    {
        Some(hex) => u64::from_str_radix(hex, 16),
        None => value.parse(),
    };
    parsed.map_err(|_| format!("invalid number {value:?}").into())
}

fn name(bytes: &[u8]) -> String {
    let end = bytes
        .iter()
        .position(|&byte| byte == 0)
        .unwrap_or(bytes.len());
    bytes[..end]
        .iter()
        .flat_map(|&byte| std::ascii::escape_default(byte))
        .map(char::from)
        .collect()
}

fn info(out: &mut impl Write, program: &Program<'_>) -> io::Result<()> {
    match &program.format {
        Format::Elf(elf) => {
            let header = &elf.header;
            writeln!(
                out,
                "ELF {:?} {:?} machine={:#x} type={:#x} entry={:#x}",
                header.class, header.endian, header.machine, header.file_type, header.entry
            )?;
            if !elf.sections.is_empty() {
                writeln!(out, "Sections")?;
                for (index, section) in elf.sections.iter().enumerate() {
                    writeln!(
                        out,
                        "  [{index}] {:<20} type={:#x} address={:#x} offset={:#x} size={:#x}",
                        name(elf.section_name(index).unwrap_or_default()),
                        section.section_type,
                        section.address,
                        section.offset,
                        section.size
                    )?;
                }
            }
        }
        Format::Pe(pe) => {
            writeln!(
                out,
                "PE {:?} machine={:#x} image_base={:#x} entry_rva={:#x}",
                pe.width, pe.machine, pe.image_base, pe.entry_rva
            )?;
            for section in &pe.sections {
                writeln!(
                    out,
                    "  {:<20} rva={:#x} virtual_size={:#x} offset={:#x} raw_size={:#x}",
                    name(&section.name),
                    section.virtual_address,
                    section.virtual_size,
                    section.raw_offset,
                    section.raw_size
                )?;
            }
        }
        Format::MachO(image) => writeln!(
            out,
            "Mach-O {:?} {:?} cpu={:#x} type={:#x}",
            image.class, image.endian, image.cpu_type, image.file_type
        )?,
        Format::Raw => writeln!(out, "Raw binary")?,
    }
    if !program.memory.blocks().is_empty() {
        writeln!(out, "Mapped memory")?;
        for block in program.memory.blocks() {
            writeln!(
                out,
                "  {:#018x}–{:#018x} {} {} offset={:#x} file_size={:#x}",
                block.range.start(),
                block.range.end(),
                block.permissions,
                block.name,
                block.file_offset,
                block.file_size()
            )?;
        }
    }
    Ok(())
}

fn print_symbols(out: &mut impl Write, elf: &Elf<'_>) -> Result<(), Box<dyn Error>> {
    for symbol in elf_symbols(elf)? {
        writeln!(
            out,
            "{:#018x} size={:#x} bind={} type={} section={} table={} {}",
            symbol.value,
            symbol.size,
            symbol.binding,
            symbol.symbol_type,
            symbol.section_index,
            symbol.table_index,
            name(symbol.name)
        )?;
    }
    Ok(())
}

fn print_relocations(out: &mut impl Write, elf: &Elf<'_>) -> Result<(), Box<dyn Error>> {
    let relocations = elf_relocations(elf)?;
    let relative = elf_relr_offsets(elf)?;
    for relocation in relocations {
        write!(
            out,
            "{:#018x} type={:#x} symbol={} table={}",
            relocation.offset,
            relocation.relocation_type,
            relocation.symbol_index,
            relocation.table_index
        )?;
        if let Some(addend) = relocation.addend {
            write!(out, " addend={addend}")?;
        }
        writeln!(out)?;
    }
    for (table, offset) in relative {
        writeln!(out, "{offset:#018x} type=RELR table={table}")?;
    }
    Ok(())
}

fn run(out: &mut impl Write, args: &[OsString]) -> Result<(), Box<dyn Error>> {
    let (command, args) = args.split_first().ok_or(USAGE)?;
    let command = command.to_str().ok_or(USAGE)?;
    if args.is_empty() && matches!(command, "--help" | "-h" | "help") {
        writeln!(out, "{USAGE}")?;
        return Ok(());
    }
    let (base, args) = match args {
        [flag, base, rest @ ..] if flag == "--raw" && matches!(command, "info" | "read") => {
            (Some(number(base)?), rest)
        }
        _ => (None, args),
    };
    let (path, read) = match (command, args) {
        ("info" | "symbols" | "relocations", [path]) => (path, None),
        ("read", [path, address, len]) => {
            let address = number(address)?;
            let len = number(len)?;
            if len > MAX_READ as u64 {
                return Err("read length exceeds 1 MiB".into());
            }
            (path, Some((address, len as usize)))
        }
        _ => return Err(USAGE.into()),
    };
    let bytes = std::fs::read(path)
        .map_err(|err| format!("{}: {err}", std::path::Path::new(path).display()))?;
    match command {
        "symbols" => return print_symbols(out, &Elf::parse(&bytes)?),
        "relocations" => return print_relocations(out, &Elf::parse(&bytes)?),
        _ => {}
    }
    let program = match base {
        Some(base) => Program::from_raw(&bytes, base)?,
        None => Program::from_bytes(&bytes)?,
    };
    if let Some((address, len)) = read {
        for (row, chunk) in program.memory.read(address, len)?.chunks(16).enumerate() {
            write!(out, "{:#018x}", address + (row * 16) as u64)?;
            for byte in chunk {
                write!(out, " {byte:02x}")?;
            }
            writeln!(out)?;
        }
    } else {
        info(out, &program)?;
    }
    Ok(())
}

fn main() -> ExitCode {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    match run(&mut io::stdout().lock(), &args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err)
            if err
                .downcast_ref::<io::Error>()
                .is_some_and(|err| err.kind() == io::ErrorKind::BrokenPipe) =>
        {
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("ferrodora: {err}");
            ExitCode::FAILURE
        }
    }
}
