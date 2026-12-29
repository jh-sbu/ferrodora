use ferrodora::analysis::{self, Architecture, CallingConvention};
use ferrodora::elf::Elf;
use ferrodora::elf_relocation::{elf_relocations, elf_relr_offsets};
use ferrodora::macho_universal::{Universal, is_universal};
use ferrodora::pe::{
    Pe, PeExceptionEntry, PeImportTarget, PeResource, PeResourceDirectory, PeResourceName,
};
use ferrodora::program::{Format, Program};
use ferrodora::project::Project;
use ferrodora::symbol::elf_symbols;
use std::error::Error;
use std::ffi::OsString;
use std::io::{self, IsTerminal, Write};
use std::process::ExitCode;

const USAGE: &str = "Usage
  ferrodora info [--raw BASE | --pe-base BASE | --reloc-base BASE | --fixup-base BASE | --slice INDEX] FILE
  ferrodora read [--raw BASE | --pe-base BASE | --reloc-base BASE | --fixup-base BASE | --slice INDEX] FILE ADDRESS LENGTH
  ferrodora symbols FILE
  ferrodora relocations FILE
  ferrodora lift [--raw BASE | --raw-x86-64-compat32 BASE | --raw-x86-32 BASE | --raw-x86-32-smm BASE | --raw-x86-16-protected BASE | --raw-x86-16-real BASE | --raw-aarch64 BASE | --raw-aarch64-be BASE | --raw-aarch64-le-ilp32 BASE | --raw-aarch64-be-ilp32 BASE | --raw-aarch64-apple BASE | --raw-arm32 BASE | --raw-thumb BASE | --raw-arm-v8-be BASE | --raw-arm-v8t-be BASE | --raw-arm-v8-lebe BASE | --raw-arm-v8m-le BASE | --raw-arm-v8m-be BASE | --raw-arm-v7-le BASE | --raw-arm-v7-be BASE | --raw-arm-v7-lebe BASE | --raw-arm-cortex-le BASE | --raw-arm-cortex-be BASE | --raw-arm-v6-le BASE | --raw-arm-v6-be BASE | --raw-arm-v5t-le BASE | --raw-arm-v5t-be BASE | --raw-arm-v5-le BASE | --raw-arm-v5-be BASE | --raw-arm-v4t-le BASE | --raw-arm-v4t-be BASE | --raw-arm-v4-le BASE | --raw-arm-v4-be BASE | --raw-powerpc32 BASE | --raw-powerpc32-le BASE | --raw-powerpc32-be-4xx BASE | --raw-powerpc32-le-4xx BASE | --raw-powerpc32-be-mpc8270 BASE | --raw-powerpc32-be-quicc BASE | --raw-powerpc32-le-quicc BASE | --raw-powerpc32-be-e500 BASE | --raw-powerpc32-le-e500 BASE | --raw-powerpc32-be-e500mc BASE | --raw-powerpc32-le-e500mc BASE | --raw-powerpc64 BASE | --raw-powerpc64-le BASE | --raw-powerpc64-be-32addr BASE | --raw-powerpc64-le-32addr BASE | --raw-powerpc64-be-a2-32addr BASE | --raw-powerpc64-le-a2-32addr BASE | --raw-powerpc64-be-a2alt BASE | --raw-powerpc64-le-a2alt BASE | --raw-powerpc64-be-a2alt-32addr BASE | --raw-powerpc64-le-a2alt-32addr BASE | --raw-powerpc64-be-vle-32addr BASE | --raw-powerpc64-be-vlealt-32addr BASE | --raw-riscv32 BASE | --raw-riscv32-andestar-v5 BASE | --raw-riscv32-i BASE | --raw-riscv32-ic BASE | --raw-riscv32-imc BASE | --raw-riscv32-g BASE | --raw-riscv32-gc BASE | --raw-riscv64 BASE | --raw-riscv64-i BASE | --raw-riscv64-ic BASE | --raw-riscv64-g BASE | --raw-riscv64-gc BASE | --raw-mips32-be BASE | --raw-mips32-le BASE | --raw-mips32-be-16e BASE | --raw-mips32-le-16e BASE | --raw-mips32-be-r6 BASE | --raw-mips32-le-r6 BASE | --raw-mips32-be-micro BASE | --raw-mips32-le-micro BASE | --raw-mips64-be BASE | --raw-mips64-le BASE | --raw-mips64-be-16e BASE | --raw-mips64-le-16e BASE | --raw-mips64-be-micro BASE | --raw-mips64-le-micro BASE | --raw-mips64-be-r6 BASE | --raw-mips64-le-r6 BASE | --raw-mips64-be-32addr BASE | --raw-mips64-le-32addr BASE | --raw-mips64-be-micro-32addr BASE | --raw-mips64-le-micro-32addr BASE | --raw-mips64-be-r6-32addr BASE | --raw-mips64-le-r6-32addr BASE | --raw-ti-msp430 BASE | --raw-ti-msp430x BASE | --raw-avr32 BASE | --raw-avr8 BASE | --raw-avr8-extended BASE | --raw-avr8-atmega256 BASE | --raw-avr8-xmega BASE | --raw-pic12c5xx BASE | --raw-pic16 BASE | --raw-pic16c5x BASE | --raw-pic16f BASE | --raw-pic17c7xx BASE | --raw-pic18 BASE | --raw-pic24e BASE | --raw-pic24f BASE | --raw-pic24h BASE | --raw-dspic30f BASE | --raw-dspic33f BASE | --raw-dspic33e BASE | --raw-dspic33c BASE | --pe-base BASE | --reloc-base BASE | --fixup-base BASE | --slice INDEX] FILE ADDRESS
  ferrodora analyze [--language ID] [--abi NAME] [--dot|--ssa|--frame|--signature|--storage|--structure|--types|--expressions|--statements|--c] FILE ADDRESS
  ferrodora decompile [--language ID] [--abi NAME] FILE [ADDRESS]
  ferrodora callgraph [--dot] FILE [ADDRESS]
  ferrodora project FILE ADDRESS OUTPUT
  ferrodora open PROJECT [OUTPUT]
  ferrodora debug FILE
  ferrodora resources FILE
  ferrodora exceptions FILE
  ferrodora tls FILE
  ferrodora load-config [--tables] FILE
  ferrodora clr FILE
  ferrodora certificates FILE
  ferrodora imports [--delay | --bound] FILE

--language selects a compatible language ID.
--abi accepts sysv-amd64, msabi, syscall, win64, win64-thiscall, cdecl, x86-cdecl, x86-win32-cdecl, x86-cdeclf, x86-stdcall, x86-fastcall, x86-thiscall, x86-win32-auto, x86-regparm1, x86-regparm2, x86-regparm3, x86-gcc-thiscall, x86-borland-fastcall, x86-borland-stdcall, x86-borland-cdecl, x86-borland-thiscall, x86-delphi-thiscall, x86-borland-auto, x86-16-stdcall-near, x86-16-cdecl-near, x86-16-stdcall-far, x86-16-cdecl-far, x86-16-regcall, x86-16-thiscall, thiscall, stdcall, aapcs64, go-abi-internal, go-thiscall, go-abi0, go-gcwrite-batch, go-gcwrite-buffered, go-duffzero, go-duffcopy, aapcs, aapcs-softfp, apcs-gnu, aapcs-win, process-entry, riscv, mips-o32, mips-eabi, mips-o64, mips-n32, mips64, ppc32, ppc32-mac, ppc64, ppc64-mac, msp430, sparc, sparc-nonwindow or loongarch.
Numbers accept decimal and 0x-prefixed hexadecimal. Slice indexes start at zero.
Read outputs up to 1 MiB as hexadecimal. Use SPACE:BYTE_ADDRESS for another space.";
const MAX_READ: usize = 1024 * 1024;

fn number(value: &OsString) -> Result<u64, Box<dyn Error>> {
    let value = value.to_str().ok_or("number is not valid UTF-8")?;
    parse_number(value)
}

// CLI imports use the preferred PE image base. ARM entry pointers can
// carry the Thumb mode bit, while analysis uses physical byte addresses.
fn image_entry(program: &Program<'_>, command: &str) -> Result<u64, Box<dyn Error>> {
    let (entry, arm) = match &program.format {
        Format::Elf(elf) if matches!(elf.header.file_type, 2 | 3) && elf.header.entry != 0 => {
            (elf.header.entry, elf.header.machine == 40)
        }
        Format::Pe(pe) if pe.entry_rva != 0 => (
            pe.image_base
                .checked_add(u64::from(pe.entry_rva))
                .ok_or("PE entry overflow")?,
            matches!(pe.machine, 0x1c0 | 0x1c2 | 0x1c4),
        ),
        _ => {
            return Err(
                format!("no default entry for this image, use {command} FILE ADDRESS").into(),
            );
        }
    };
    Ok(if arm { entry & !1 } else { entry })
}

fn parse_number(value: &str) -> Result<u64, Box<dyn Error>> {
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
                "PE {:?} machine={:#x} image_base={:#x} entry_rva={:#x} section_alignment={:#x} file_alignment={:#x}",
                pe.width,
                pe.machine,
                pe.image_base,
                pe.entry_rva,
                pe.section_alignment,
                pe.file_alignment
            )?;
            if let Some(headers) = program.memory.blocks().first()
                && headers.range.start() != pe.image_base
            {
                writeln!(out, "  load_base={:#x}", headers.range.start())?;
            }
            for warning in &pe.warnings {
                writeln!(out, "  warning: {warning}")?;
            }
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
            if pe.directories.iter().any(|entry| entry.size != 0) {
                writeln!(out, "Data directories")?;
                for entry in pe.directories.iter().filter(|entry| entry.size != 0) {
                    let label = if entry.is_file_offset() {
                        "offset"
                    } else {
                        "rva"
                    };
                    write!(
                        out,
                        "  [{}] {label}={:#x} size={:#x}",
                        entry.index, entry.address, entry.size
                    )?;
                    if !entry.is_file_offset()
                        && let Some(offset) = pe.rva_to_file_offset(entry.address, entry.size)
                    {
                        write!(out, " offset={offset:#x}")?;
                    }
                    writeln!(out)?;
                }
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
    if !program.memory.typed_blocks().is_empty() {
        writeln!(out, "Additional address spaces")?;
        for block in program.memory.typed_blocks() {
            let space = program.memory.space(block.start.space_id()).unwrap();
            let start = block.start.word_offset() as u128 * space.unit_bytes() as u128;
            writeln!(
                out,
                "  {}:{start:#x}–{:#x} {} {} offset={:#x} file_size={:#x}",
                space.id(),
                start + block.byte_len as u128 - 1,
                block.permissions,
                block.name,
                block.file_offset,
                block.file_size()
            )?;
        }
    }
    Ok(())
}

fn universal_info(out: &mut impl Write, universal: &Universal<'_>) -> io::Result<()> {
    writeln!(out, "Universal Mach-O")?;
    for (index, arch) in universal.arches.iter().enumerate() {
        writeln!(
            out,
            "  [{index}] cpu={:#x} subtype={:#x} offset={:#x} size={:#x} align=2^{}",
            arch.cpu_type, arch.cpu_subtype, arch.offset, arch.size, arch.alignment
        )?;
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

fn print_pe_symbols(out: &mut impl Write, bytes: &[u8]) -> Result<(), Box<dyn Error>> {
    let pe = Pe::parse_recovering(bytes)?;
    if let Some(exports) = pe.exports(bytes)? {
        for export in exports.entries {
            if export.rva == 0 {
                continue;
            }
            let forwarder = export
                .forwarder
                .map(|s| format!(" forwarder={}", name(s)))
                .unwrap_or_default();
            if export.names.is_empty() {
                writeln!(
                    out,
                    "rva={:#x} ordinal={}{}",
                    export.rva, export.ordinal, forwarder
                )?;
            } else {
                for symbol in export.names {
                    writeln!(
                        out,
                        "rva={:#x} ordinal={}{} {}",
                        export.rva,
                        export.ordinal,
                        forwarder,
                        name(symbol)
                    )?;
                }
            }
        }
    }
    Ok(())
}

fn print_pe_tls(out: &mut impl Write, bytes: &[u8]) -> Result<(), Box<dyn Error>> {
    if let Some(tls) = Pe::parse_recovering(bytes)?.tls(bytes)? {
        writeln!(
            out,
            "raw_start_va={:#x} raw_end_va={:#x} index_va={:#x} callbacks_va={:#x} zero_fill={} characteristics={:#x}",
            tls.raw_start_va,
            tls.raw_end_va,
            tls.index_va,
            tls.callbacks_va,
            tls.zero_fill_size,
            tls.characteristics
        )?;
        for va in tls.callbacks {
            writeln!(out, "callback_va={va:#x}")?;
        }
    }
    Ok(())
}

fn print_resources(
    out: &mut impl Write,
    dir: &PeResourceDirectory,
    path: &mut String,
) -> io::Result<()> {
    for (name, child) in &dir.entries {
        let len = path.len();
        if len != 0 {
            path.push('/');
        }
        match name {
            PeResourceName::Name(text) => path.push_str(&format!("{text:?}")),
            PeResourceName::Id(id) => path.push_str(&id.to_string()),
        }
        match child {
            PeResource::Directory(sub) => print_resources(out, sub, path)?,
            PeResource::Data(data) => writeln!(
                out,
                "path={path} rva={:#x} size={} code_page={} reserved={:#x}",
                data.rva, data.size, data.code_page, data.reserved
            )?,
        }
        path.truncate(len);
    }
    Ok(())
}

fn print_pe_import_target(out: &mut impl Write, target: PeImportTarget<'_>) -> io::Result<()> {
    match target {
        PeImportTarget::Name { hint, name: symbol } => {
            writeln!(out, " hint={hint} {}", name(symbol))
        }
        PeImportTarget::Ordinal(ordinal) => writeln!(out, " ordinal={ordinal}"),
    }
}

fn print_pe_imports(out: &mut impl Write, bytes: &[u8]) -> Result<(), Box<dyn Error>> {
    let pe = Pe::parse_recovering(bytes)?;
    for library in pe.imports(bytes)?.unwrap_or_default() {
        for entry in library.entries {
            write!(
                out,
                "dll={} iat_rva={:#x}",
                name(library.name),
                entry.iat_rva
            )?;
            print_pe_import_target(out, entry.target)?;
        }
    }
    Ok(())
}

fn print_pe_delay_imports(out: &mut impl Write, bytes: &[u8]) -> Result<(), Box<dyn Error>> {
    let pe = Pe::parse_recovering(bytes)?;
    for library in pe.delay_imports(bytes)?.unwrap_or_default() {
        if library.entries.is_empty() {
            writeln!(
                out,
                "dll={} timestamp={:#x}",
                name(library.name),
                library.timestamp
            )?;
        }
        for entry in library.entries {
            write!(
                out,
                "dll={} timestamp={:#x} iat_rva={:#x}",
                name(library.name),
                library.timestamp,
                entry.iat_rva
            )?;
            print_pe_import_target(out, entry.target)?;
        }
    }
    Ok(())
}

fn print_pe_bound_imports(out: &mut impl Write, bytes: &[u8]) -> Result<(), Box<dyn Error>> {
    let pe = Pe::parse_recovering(bytes)?;
    for library in pe.bound_imports(bytes)?.unwrap_or_default() {
        if library.forwarders.is_empty() {
            writeln!(
                out,
                "dll={} timestamp={:#x}",
                name(library.name),
                library.timestamp
            )?;
        }
        for forwarder in library.forwarders {
            writeln!(
                out,
                "dll={} timestamp={:#x} forwarder={} forwarder_timestamp={:#x}",
                name(library.name),
                library.timestamp,
                name(forwarder.name),
                forwarder.timestamp
            )?;
        }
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

fn print_pe_relocations(out: &mut impl Write, bytes: &[u8]) -> Result<(), Box<dyn Error>> {
    let pe = Pe::parse_recovering(bytes)?;
    for block in pe.base_relocations(bytes)?.unwrap_or_default() {
        for entry in block.entries {
            write!(
                out,
                "{:#010x} type={:#x}",
                entry.target_rva, entry.type_nibble
            )?;
            if let Some(adjustment) = entry.highadj_adjustment {
                write!(out, " highadj={adjustment}")?;
            }
            writeln!(out)?;
        }
    }
    Ok(())
}

enum Input {
    Auto,
    Raw(u64, Architecture),
    PeBase(u64),
    Relocatable(u64),
    Fixups(u64),
    Slice(usize),
}

fn run(out: &mut impl Write, args: &[OsString]) -> Result<(), Box<dyn Error>> {
    let (command, args) = args.split_first().ok_or(USAGE)?;
    let command = command.to_str().ok_or(USAGE)?;
    if args.is_empty() && matches!(command, "--help" | "-h" | "help") {
        writeln!(out, "{USAGE}")?;
        return Ok(());
    }
    if command == "project" {
        let [path, entry, output] = args else {
            return Err(USAGE.into());
        };
        let project = Project::new(std::fs::read(path)?, number(entry)?)?;
        return project.save(std::fs::File::create_new(output)?);
    }
    if command == "open" {
        let [path, output @ ..] = args else {
            return Err(USAGE.into());
        };
        if output.len() > 1 {
            return Err(USAGE.into());
        }
        let mut project = Project::open(&std::fs::read(path)?)?;
        let input = io::stdin().lock();
        let interactive = input.is_terminal();
        project.navigate(input, out, interactive, |_, cmd, _| {
            Err(format!(
                "unknown command {cmd}, expected show, list, go ADDRESS, next, taken, case INDEX, home or quit"
            )
            .into())
        })?;
        if let [path] = output {
            project.save(std::fs::File::create_new(path)?)?;
        }
        return Ok(());
    }
    let (input, args) = match args {
        [flag, value, rest @ ..]
            if matches!(command, "info" | "read" | "lift" | "analyze" | "decompile") =>
        {
            match flag.to_str() {
                Some("--raw-x86-64-compat32") if command == "lift" => (
                    Input::Raw(number(value)?, Architecture::X86_64Compat32),
                    rest,
                ),
                Some("--raw-x86-32") if command == "lift" => {
                    (Input::Raw(number(value)?, Architecture::X86_32), rest)
                }
                Some("--raw-x86-32-smm") if matches!(command, "lift" | "analyze" | "decompile") => {
                    (Input::Raw(number(value)?, Architecture::X86_32Smm), rest)
                }
                Some("--raw-x86-16-protected")
                    if matches!(command, "lift" | "analyze" | "decompile") =>
                {
                    (
                        Input::Raw(number(value)?, Architecture::X86_16Protected),
                        rest,
                    )
                }
                Some("--raw-x86-16-real")
                    if matches!(command, "lift" | "analyze" | "decompile") =>
                {
                    (Input::Raw(number(value)?, Architecture::X86_16Real), rest)
                }
                Some("--raw-aarch64") if command == "lift" => {
                    (Input::Raw(number(value)?, Architecture::AArch64), rest)
                }
                Some("--raw-aarch64-be") if command == "lift" => {
                    (Input::Raw(number(value)?, Architecture::AArch64Be), rest)
                }
                Some("--raw-aarch64-le-ilp32") if command == "lift" => (
                    Input::Raw(number(value)?, Architecture::AArch64LeIlp32),
                    rest,
                ),
                Some("--raw-aarch64-be-ilp32") if command == "lift" => (
                    Input::Raw(number(value)?, Architecture::AArch64BeIlp32),
                    rest,
                ),
                Some("--raw-aarch64-apple") if command == "lift" => {
                    (Input::Raw(number(value)?, Architecture::AArch64Apple), rest)
                }
                Some("--raw-arm32") if command == "lift" => {
                    (Input::Raw(number(value)?, Architecture::Arm32), rest)
                }
                Some("--raw-thumb") if command == "lift" => {
                    (Input::Raw(number(value)?, Architecture::Thumb), rest)
                }
                Some("--raw-arm-v8-be") if command == "lift" => {
                    (Input::Raw(number(value)?, Architecture::ArmV8Be), rest)
                }
                Some("--raw-arm-v8t-be") if command == "lift" => {
                    (Input::Raw(number(value)?, Architecture::ArmV8BeThumb), rest)
                }
                Some("--raw-arm-v8-lebe") if command == "lift" => {
                    (Input::Raw(number(value)?, Architecture::ArmV8LeBe), rest)
                }
                Some("--raw-arm-v8m-le") if command == "lift" => {
                    (Input::Raw(number(value)?, Architecture::ArmV8mLe), rest)
                }
                Some("--raw-arm-v8m-be") if command == "lift" => {
                    (Input::Raw(number(value)?, Architecture::ArmV8mBe), rest)
                }
                Some("--raw-arm-v7-le") if command == "lift" => {
                    (Input::Raw(number(value)?, Architecture::ArmV7Le), rest)
                }
                Some("--raw-arm-v7-be") if command == "lift" => {
                    (Input::Raw(number(value)?, Architecture::ArmV7Be), rest)
                }
                Some("--raw-arm-v7-lebe") if command == "lift" => {
                    (Input::Raw(number(value)?, Architecture::ArmV7LeBe), rest)
                }
                Some("--raw-arm-cortex-le") if command == "lift" => {
                    (Input::Raw(number(value)?, Architecture::ArmCortexLe), rest)
                }
                Some("--raw-arm-cortex-be") if command == "lift" => {
                    (Input::Raw(number(value)?, Architecture::ArmCortexBe), rest)
                }
                Some("--raw-arm-v6-le") if command == "lift" => {
                    (Input::Raw(number(value)?, Architecture::ArmV6Le), rest)
                }
                Some("--raw-arm-v6-be") if command == "lift" => {
                    (Input::Raw(number(value)?, Architecture::ArmV6Be), rest)
                }
                Some("--raw-arm-v5t-le") if command == "lift" => {
                    (Input::Raw(number(value)?, Architecture::ArmV5tLe), rest)
                }
                Some("--raw-arm-v5t-be") if command == "lift" => {
                    (Input::Raw(number(value)?, Architecture::ArmV5tBe), rest)
                }
                Some("--raw-arm-v5-le") if command == "lift" => {
                    (Input::Raw(number(value)?, Architecture::ArmV5Le), rest)
                }
                Some("--raw-arm-v5-be") if command == "lift" => {
                    (Input::Raw(number(value)?, Architecture::ArmV5Be), rest)
                }
                Some("--raw-arm-v4t-le") if command == "lift" => {
                    (Input::Raw(number(value)?, Architecture::ArmV4tLe), rest)
                }
                Some("--raw-arm-v4t-be") if command == "lift" => {
                    (Input::Raw(number(value)?, Architecture::ArmV4tBe), rest)
                }
                Some("--raw-arm-v4-le") if command == "lift" => {
                    (Input::Raw(number(value)?, Architecture::ArmV4Le), rest)
                }
                Some("--raw-arm-v4-be") if command == "lift" => {
                    (Input::Raw(number(value)?, Architecture::ArmV4Be), rest)
                }
                Some("--raw-powerpc32") if command == "lift" => {
                    (Input::Raw(number(value)?, Architecture::PowerPC32), rest)
                }
                Some("--raw-powerpc32-le") if command == "lift" => {
                    (Input::Raw(number(value)?, Architecture::PowerPC32Le), rest)
                }
                Some("--raw-powerpc32-be-4xx") if command == "lift" => (
                    Input::Raw(number(value)?, Architecture::PowerPC32Be4xx),
                    rest,
                ),
                Some("--raw-powerpc32-le-4xx") if command == "lift" => (
                    Input::Raw(number(value)?, Architecture::PowerPC32Le4xx),
                    rest,
                ),
                Some("--raw-powerpc32-be-mpc8270") if command == "lift" => (
                    Input::Raw(number(value)?, Architecture::PowerPC32BeMpc8270),
                    rest,
                ),
                Some("--raw-powerpc32-be-quicc") if command == "lift" => (
                    Input::Raw(number(value)?, Architecture::PowerPC32BeQuicc),
                    rest,
                ),
                Some("--raw-powerpc32-le-quicc") if command == "lift" => (
                    Input::Raw(number(value)?, Architecture::PowerPC32LeQuicc),
                    rest,
                ),
                Some("--raw-powerpc32-be-e500") if command == "lift" => (
                    Input::Raw(number(value)?, Architecture::PowerPC32BeE500),
                    rest,
                ),
                Some("--raw-powerpc32-le-e500") if command == "lift" => (
                    Input::Raw(number(value)?, Architecture::PowerPC32LeE500),
                    rest,
                ),
                Some("--raw-powerpc32-be-e500mc") if command == "lift" => (
                    Input::Raw(number(value)?, Architecture::PowerPC32BeE500mc),
                    rest,
                ),
                Some("--raw-powerpc32-le-e500mc") if command == "lift" => (
                    Input::Raw(number(value)?, Architecture::PowerPC32LeE500mc),
                    rest,
                ),
                Some("--raw-powerpc64") if command == "lift" => {
                    (Input::Raw(number(value)?, Architecture::PowerPC64), rest)
                }
                Some("--raw-powerpc64-le") if command == "lift" => {
                    (Input::Raw(number(value)?, Architecture::PowerPC64Le), rest)
                }
                Some("--raw-powerpc64-be-32addr") if command == "lift" => (
                    Input::Raw(number(value)?, Architecture::PowerPC64Be32Addr),
                    rest,
                ),
                Some("--raw-powerpc64-le-32addr") if command == "lift" => (
                    Input::Raw(number(value)?, Architecture::PowerPC64Le32Addr),
                    rest,
                ),
                Some("--raw-powerpc64-be-a2-32addr") if command == "lift" => (
                    Input::Raw(number(value)?, Architecture::PowerPC64BeA232Addr),
                    rest,
                ),
                Some("--raw-powerpc64-le-a2-32addr") if command == "lift" => (
                    Input::Raw(number(value)?, Architecture::PowerPC64LeA232Addr),
                    rest,
                ),
                Some("--raw-powerpc64-be-a2alt") if command == "lift" => (
                    Input::Raw(number(value)?, Architecture::PowerPC64BeA2Alt),
                    rest,
                ),
                Some("--raw-powerpc64-le-a2alt") if command == "lift" => (
                    Input::Raw(number(value)?, Architecture::PowerPC64LeA2Alt),
                    rest,
                ),
                Some("--raw-powerpc64-be-a2alt-32addr") if command == "lift" => (
                    Input::Raw(number(value)?, Architecture::PowerPC64BeA2Alt32Addr),
                    rest,
                ),
                Some("--raw-powerpc64-le-a2alt-32addr") if command == "lift" => (
                    Input::Raw(number(value)?, Architecture::PowerPC64LeA2Alt32Addr),
                    rest,
                ),
                Some("--raw-powerpc64-be-vle-32addr") if command == "lift" => (
                    Input::Raw(number(value)?, Architecture::PowerPC64BeVle32Addr),
                    rest,
                ),
                Some("--raw-powerpc64-be-vlealt-32addr") if command == "lift" => (
                    Input::Raw(number(value)?, Architecture::PowerPC64BeVleAlt32Addr),
                    rest,
                ),
                Some("--raw-riscv32") if command == "lift" => {
                    (Input::Raw(number(value)?, Architecture::RiscV32), rest)
                }
                Some("--raw-riscv32-andestar-v5") if command == "lift" => (
                    Input::Raw(number(value)?, Architecture::RiscV32AndeStarV5),
                    rest,
                ),
                Some("--raw-riscv32-i") if command == "lift" => {
                    (Input::Raw(number(value)?, Architecture::RiscV32I), rest)
                }
                Some("--raw-riscv32-ic") if command == "lift" => {
                    (Input::Raw(number(value)?, Architecture::RiscV32IC), rest)
                }
                Some("--raw-riscv32-imc") if command == "lift" => {
                    (Input::Raw(number(value)?, Architecture::RiscV32IMC), rest)
                }
                Some("--raw-riscv32-g") if command == "lift" => {
                    (Input::Raw(number(value)?, Architecture::RiscV32G), rest)
                }
                Some("--raw-riscv32-gc") if command == "lift" => {
                    (Input::Raw(number(value)?, Architecture::RiscV32GC), rest)
                }
                Some("--raw-riscv64") if command == "lift" => {
                    (Input::Raw(number(value)?, Architecture::RiscV64), rest)
                }
                Some("--raw-riscv64-i") if command == "lift" => {
                    (Input::Raw(number(value)?, Architecture::RiscV64I), rest)
                }
                Some("--raw-riscv64-ic") if command == "lift" => {
                    (Input::Raw(number(value)?, Architecture::RiscV64IC), rest)
                }
                Some("--raw-riscv64-g") if command == "lift" => {
                    (Input::Raw(number(value)?, Architecture::RiscV64G), rest)
                }
                Some("--raw-riscv64-gc") if command == "lift" => {
                    (Input::Raw(number(value)?, Architecture::RiscV64GC), rest)
                }
                Some("--raw-mips32-be") if command == "lift" => {
                    (Input::Raw(number(value)?, Architecture::Mips32Be), rest)
                }
                Some("--raw-mips32-le") if command == "lift" => {
                    (Input::Raw(number(value)?, Architecture::Mips32Le), rest)
                }
                Some("--raw-mips32-be-16e") if command == "lift" => {
                    (Input::Raw(number(value)?, Architecture::Mips32Be16e), rest)
                }
                Some("--raw-mips32-le-16e") if command == "lift" => {
                    (Input::Raw(number(value)?, Architecture::Mips32Le16e), rest)
                }
                Some("--raw-mips32-be-r6") if command == "lift" => {
                    (Input::Raw(number(value)?, Architecture::Mips32BeR6), rest)
                }
                Some("--raw-mips32-le-r6") if command == "lift" => {
                    (Input::Raw(number(value)?, Architecture::Mips32LeR6), rest)
                }
                Some("--raw-mips32-be-micro") if command == "lift" => (
                    Input::Raw(number(value)?, Architecture::Mips32BeMicro),
                    rest,
                ),
                Some("--raw-mips32-le-micro") if command == "lift" => (
                    Input::Raw(number(value)?, Architecture::Mips32LeMicro),
                    rest,
                ),
                Some("--raw-mips64-be") if command == "lift" => {
                    (Input::Raw(number(value)?, Architecture::Mips64Be), rest)
                }
                Some("--raw-mips64-le") if command == "lift" => {
                    (Input::Raw(number(value)?, Architecture::Mips64Le), rest)
                }
                Some("--raw-mips64-be-16e") if command == "lift" => {
                    (Input::Raw(number(value)?, Architecture::Mips64Be16e), rest)
                }
                Some("--raw-mips64-le-16e") if command == "lift" => {
                    (Input::Raw(number(value)?, Architecture::Mips64Le16e), rest)
                }
                Some("--raw-mips64-be-micro") if command == "lift" => (
                    Input::Raw(number(value)?, Architecture::Mips64BeMicro),
                    rest,
                ),
                Some("--raw-mips64-le-micro") if command == "lift" => (
                    Input::Raw(number(value)?, Architecture::Mips64LeMicro),
                    rest,
                ),
                Some("--raw-mips64-be-r6") if command == "lift" => {
                    (Input::Raw(number(value)?, Architecture::Mips64BeR6), rest)
                }
                Some("--raw-mips64-le-r6") if command == "lift" => {
                    (Input::Raw(number(value)?, Architecture::Mips64LeR6), rest)
                }
                Some("--raw-mips64-be-32addr") if command == "lift" => (
                    Input::Raw(number(value)?, Architecture::Mips64Be32Addr),
                    rest,
                ),
                Some("--raw-mips64-le-32addr") if command == "lift" => (
                    Input::Raw(number(value)?, Architecture::Mips64Le32Addr),
                    rest,
                ),
                Some("--raw-mips64-be-micro-32addr") if command == "lift" => (
                    Input::Raw(number(value)?, Architecture::Mips64BeMicro32Addr),
                    rest,
                ),
                Some("--raw-mips64-le-micro-32addr") if command == "lift" => (
                    Input::Raw(number(value)?, Architecture::Mips64LeMicro32Addr),
                    rest,
                ),
                Some("--raw-mips64-be-r6-32addr") if command == "lift" => (
                    Input::Raw(number(value)?, Architecture::Mips64BeR632Addr),
                    rest,
                ),
                Some("--raw-mips64-le-r6-32addr") if command == "lift" => (
                    Input::Raw(number(value)?, Architecture::Mips64LeR632Addr),
                    rest,
                ),
                Some("--raw-ti-msp430") if command == "lift" => {
                    (Input::Raw(number(value)?, Architecture::TiMsp430), rest)
                }
                Some("--raw-ti-msp430x") if command == "lift" => {
                    (Input::Raw(number(value)?, Architecture::TiMsp430X), rest)
                }
                Some("--raw-avr32") if command == "lift" => {
                    (Input::Raw(number(value)?, Architecture::Avr32), rest)
                }
                Some("--raw-avr8") if command == "lift" => {
                    (Input::Raw(number(value)?, Architecture::Avr8), rest)
                }
                Some("--raw-avr8-extended") if command == "lift" => {
                    (Input::Raw(number(value)?, Architecture::Avr8Extended), rest)
                }
                Some("--raw-avr8-atmega256") if command == "lift" => (
                    Input::Raw(number(value)?, Architecture::Avr8Atmega256),
                    rest,
                ),
                Some("--raw-avr8-xmega") if command == "lift" => {
                    (Input::Raw(number(value)?, Architecture::Avr8Xmega), rest)
                }
                Some("--raw-pic12c5xx") if command == "lift" => {
                    (Input::Raw(number(value)?, Architecture::Pic12C5xx), rest)
                }
                Some("--raw-pic16") if command == "lift" => {
                    (Input::Raw(number(value)?, Architecture::Pic16), rest)
                }
                Some("--raw-pic16c5x") if command == "lift" => {
                    (Input::Raw(number(value)?, Architecture::Pic16C5x), rest)
                }
                Some("--raw-pic16f") if command == "lift" => {
                    (Input::Raw(number(value)?, Architecture::Pic16F), rest)
                }
                Some("--raw-pic17c7xx") if command == "lift" => {
                    (Input::Raw(number(value)?, Architecture::Pic17C7xx), rest)
                }
                Some("--raw-pic18") if command == "lift" => {
                    (Input::Raw(number(value)?, Architecture::Pic18), rest)
                }
                Some("--raw-pic24e") if command == "lift" => {
                    (Input::Raw(number(value)?, Architecture::Pic24E), rest)
                }
                Some("--raw-pic24f") if command == "lift" => {
                    (Input::Raw(number(value)?, Architecture::Pic24F), rest)
                }
                Some("--raw-pic24h") if command == "lift" => {
                    (Input::Raw(number(value)?, Architecture::Pic24H), rest)
                }
                Some("--raw-dspic30f") if command == "lift" => {
                    (Input::Raw(number(value)?, Architecture::DsPic30F), rest)
                }
                Some("--raw-dspic33f") if command == "lift" => {
                    (Input::Raw(number(value)?, Architecture::DsPic33F), rest)
                }
                Some("--raw-dspic33e") if command == "lift" => {
                    (Input::Raw(number(value)?, Architecture::DsPic33E), rest)
                }
                Some("--raw-dspic33c") if command == "lift" => {
                    (Input::Raw(number(value)?, Architecture::DsPic33C), rest)
                }
                Some("--raw-6502") if command == "lift" => {
                    (Input::Raw(number(value)?, Architecture::M6502), rest)
                }
                Some("--raw-65c02") if command == "lift" => {
                    (Input::Raw(number(value)?, Architecture::M65C02), rest)
                }
                Some("--raw-68000") if command == "lift" => {
                    (Input::Raw(number(value)?, Architecture::M68000), rest)
                }
                Some("--raw-68030") if command == "lift" => {
                    (Input::Raw(number(value)?, Architecture::M68030), rest)
                }
                Some("--raw-68020") if command == "lift" => {
                    (Input::Raw(number(value)?, Architecture::M68020), rest)
                }
                Some("--raw-coldfire") if command == "lift" => {
                    (Input::Raw(number(value)?, Architecture::Coldfire), rest)
                }
                Some("--raw-cpu32") if command == "lift" => {
                    (Input::Raw(number(value)?, Architecture::Cpu32), rest)
                }
                Some("--raw-8048") if command == "lift" => {
                    (Input::Raw(number(value)?, Architecture::I8048), rest)
                }
                Some("--raw-8051") if command == "lift" => {
                    (Input::Raw(number(value)?, Architecture::I8051), rest)
                }
                Some("--raw-80251") if command == "lift" => {
                    (Input::Raw(number(value)?, Architecture::I80251), rest)
                }
                Some("--raw-80390") if command == "lift" => {
                    (Input::Raw(number(value)?, Architecture::I80390), rest)
                }
                Some("--raw-mx51") if command == "lift" => {
                    (Input::Raw(number(value)?, Architecture::Mx51), rest)
                }
                Some("--raw-cip51") if command == "lift" => {
                    (Input::Raw(number(value)?, Architecture::Cip51), rest)
                }
                Some("--raw-8085") if command == "lift" => {
                    (Input::Raw(number(value)?, Architecture::I8085), rest)
                }
                Some("--raw-bpf") if command == "lift" => {
                    (Input::Raw(number(value)?, Architecture::Bpf), rest)
                }
                Some("--raw-cp1600") if command == "lift" => {
                    (Input::Raw(number(value)?, Architecture::Cp1600), rest)
                }
                Some("--raw-cr16c") if command == "lift" => {
                    (Input::Raw(number(value)?, Architecture::Cr16C), rest)
                }
                Some("--raw-data-le") if command == "lift" => {
                    (Input::Raw(number(value)?, Architecture::DataLe), rest)
                }
                Some("--raw-data-be") if command == "lift" => {
                    (Input::Raw(number(value)?, Architecture::DataBe), rest)
                }
                Some("--raw-dalvik") if command == "lift" => {
                    (Input::Raw(number(value)?, Architecture::Dalvik), rest)
                }
                Some("--raw-dalvik-dex-base") if command == "lift" => (
                    Input::Raw(number(value)?, Architecture::DalvikDexBase),
                    rest,
                ),
                Some("--raw-dalvik-dex-kitkat") if command == "lift" => (
                    Input::Raw(number(value)?, Architecture::DalvikDexKitKat),
                    rest,
                ),
                Some("--raw-dalvik-odex-kitkat") if command == "lift" => (
                    Input::Raw(number(value)?, Architecture::DalvikOdexKitKat),
                    rest,
                ),
                Some("--raw-dalvik-dex-lollipop") if command == "lift" => (
                    Input::Raw(number(value)?, Architecture::DalvikDexLollipop),
                    rest,
                ),
                Some("--raw-dalvik-marshmallow") if command == "lift" => (
                    Input::Raw(number(value)?, Architecture::DalvikMarshmallow),
                    rest,
                ),
                Some("--raw-dalvik-dex-nougat") if command == "lift" => (
                    Input::Raw(number(value)?, Architecture::DalvikDexNougat),
                    rest,
                ),
                Some("--raw-dalvik-dex-oreo") if command == "lift" => (
                    Input::Raw(number(value)?, Architecture::DalvikDexOreo),
                    rest,
                ),
                Some("--raw-dalvik-dex-pie") if command == "lift" => {
                    (Input::Raw(number(value)?, Architecture::DalvikDexPie), rest)
                }
                Some("--raw-dalvik-dex-android10") if command == "lift" => (
                    Input::Raw(number(value)?, Architecture::DalvikDexAndroid10),
                    rest,
                ),
                Some("--raw-dalvik-dex-android11") if command == "lift" => (
                    Input::Raw(number(value)?, Architecture::DalvikDexAndroid11),
                    rest,
                ),
                Some("--raw-dalvik-dex-android12") if command == "lift" => (
                    Input::Raw(number(value)?, Architecture::DalvikDexAndroid12),
                    rest,
                ),
                Some("--raw-dalvik-dex-android13") if command == "lift" => (
                    Input::Raw(number(value)?, Architecture::DalvikDexAndroid13),
                    rest,
                ),
                Some("--raw-hc05") if command == "lift" => {
                    (Input::Raw(number(value)?, Architecture::Hc05), rest)
                }
                Some("--raw-hc05-m68hc05tb") if command == "lift" => (
                    Input::Raw(number(value)?, Architecture::Hc05M68Hc05Tb),
                    rest,
                ),
                Some("--raw-hc08") if command == "lift" => {
                    (Input::Raw(number(value)?, Architecture::Hc08), rest)
                }
                Some("--raw-hc08-mc68hc908qy4") if command == "lift" => (
                    Input::Raw(number(value)?, Architecture::Hc08Mc68Hc908Qy4),
                    rest,
                ),
                Some("--raw-hcs08") if command == "lift" => {
                    (Input::Raw(number(value)?, Architecture::Hcs08), rest)
                }
                Some("--raw-hcs08-mc9s08gb60") if command == "lift" => (
                    Input::Raw(number(value)?, Architecture::Hcs08Mc9S08Gb60),
                    rest,
                ),
                Some("--raw-hc12") if command == "lift" => {
                    (Input::Raw(number(value)?, Architecture::Hc12), rest)
                }
                Some("--raw-hcs12") if command == "lift" => {
                    (Input::Raw(number(value)?, Architecture::Hcs12), rest)
                }
                Some("--raw-hcs12x") if command == "lift" => {
                    (Input::Raw(number(value)?, Architecture::Hcs12X), rest)
                }
                Some("--raw-hcs12-legacy") if command == "lift" => {
                    (Input::Raw(number(value)?, Architecture::Hcs12Legacy), rest)
                }
                Some("--raw-hexagon") if command == "lift" => {
                    (Input::Raw(number(value)?, Architecture::Hexagon), rest)
                }
                Some("--raw-jvm") if command == "lift" => {
                    (Input::Raw(number(value)?, Architecture::Jvm), rest)
                }
                Some("--raw-loongarch32-f32") if command == "lift" => (
                    Input::Raw(number(value)?, Architecture::LoongArch32Ilp32f),
                    rest,
                ),
                Some("--raw-loongarch32-f64") if command == "lift" => (
                    Input::Raw(number(value)?, Architecture::LoongArch32Ilp32d),
                    rest,
                ),
                Some("--raw-loongarch64-f32") if command == "lift" => (
                    Input::Raw(number(value)?, Architecture::LoongArch64Lp64f),
                    rest,
                ),
                Some("--raw-loongarch64-f64") if command == "lift" => (
                    Input::Raw(number(value)?, Architecture::LoongArch64Lp64d),
                    rest,
                ),
                Some("--raw-m16c60") if command == "lift" => {
                    (Input::Raw(number(value)?, Architecture::M16C60), rest)
                }
                Some("--raw-m16c80") if command == "lift" => {
                    (Input::Raw(number(value)?, Architecture::M16C80), rest)
                }
                Some("--raw-m8c") if command == "lift" => {
                    (Input::Raw(number(value)?, Architecture::M8C), rest)
                }
                Some("--raw-6805") if command == "lift" => {
                    (Input::Raw(number(value)?, Architecture::M6805), rest)
                }
                Some("--raw-6809") if command == "lift" => {
                    (Input::Raw(number(value)?, Architecture::M6809), rest)
                }
                Some("--raw-h6309") if command == "lift" => {
                    (Input::Raw(number(value)?, Architecture::H6309), rest)
                }
                Some("--raw-mcs96") if command == "lift" => {
                    (Input::Raw(number(value)?, Architecture::Mcs96), rest)
                }
                Some("--raw-nds32-be") if command == "lift" => {
                    (Input::Raw(number(value)?, Architecture::Nds32Be), rest)
                }
                Some("--raw-nds32-le") if command == "lift" => {
                    (Input::Raw(number(value)?, Architecture::Nds32Le), rest)
                }
                Some("--raw-pa-risc") if command == "lift" => {
                    (Input::Raw(number(value)?, Architecture::PaRisc32Be), rest)
                }
                Some("--raw-sparc32") if command == "lift" => {
                    (Input::Raw(number(value)?, Architecture::Sparc32), rest)
                }
                Some("--raw-sparc64") if command == "lift" => {
                    (Input::Raw(number(value)?, Architecture::Sparc64), rest)
                }
                Some("--raw-sh1") if command == "lift" => {
                    (Input::Raw(number(value)?, Architecture::Sh1), rest)
                }
                Some("--raw-sh2") if command == "lift" => {
                    (Input::Raw(number(value)?, Architecture::Sh2), rest)
                }
                Some("--raw-sh2a") if command == "lift" => {
                    (Input::Raw(number(value)?, Architecture::Sh2a), rest)
                }
                Some("--raw-superh4-be") if command == "lift" => {
                    (Input::Raw(number(value)?, Architecture::SuperH4Be), rest)
                }
                Some("--raw-superh4-le") if command == "lift" => {
                    (Input::Raw(number(value)?, Architecture::SuperH4Le), rest)
                }
                Some("--raw-ebpf-be") if command == "lift" => {
                    (Input::Raw(number(value)?, Architecture::EbpfBe), rest)
                }
                Some("--raw-ebpf-le") if command == "lift" => {
                    (Input::Raw(number(value)?, Architecture::EbpfLe), rest)
                }
                Some("--raw-v850") if command == "lift" => {
                    (Input::Raw(number(value)?, Architecture::V850), rest)
                }
                Some("--raw-v850e3v5") if command == "lift" => {
                    (Input::Raw(number(value)?, Architecture::V850e3v5), rest)
                }
                Some("--raw-xtensa-be") if command == "lift" => {
                    (Input::Raw(number(value)?, Architecture::XtensaBe), rest)
                }
                Some("--raw-xtensa-le") if command == "lift" => {
                    (Input::Raw(number(value)?, Architecture::XtensaLe), rest)
                }
                Some("--raw-z80") if command == "lift" => {
                    (Input::Raw(number(value)?, Architecture::Z80), rest)
                }
                Some("--raw-z8401x") if command == "lift" => {
                    (Input::Raw(number(value)?, Architecture::Z8401x), rest)
                }
                Some("--raw-z180") if command == "lift" => {
                    (Input::Raw(number(value)?, Architecture::Z180), rest)
                }
                Some("--raw-z182") if command == "lift" => {
                    (Input::Raw(number(value)?, Architecture::Z182), rest)
                }
                Some("--raw-tricore") if command == "lift" => {
                    (Input::Raw(number(value)?, Architecture::Tricore), rest)
                }
                Some("--raw-tricore-tc172x") if command == "lift" => (
                    Input::Raw(number(value)?, Architecture::TricoreTc172x),
                    rest,
                ),
                Some("--raw-tricore-tc176x") if command == "lift" => (
                    Input::Raw(number(value)?, Architecture::TricoreTc176x),
                    rest,
                ),
                Some("--raw-tricore-tc29x") if command == "lift" => {
                    (Input::Raw(number(value)?, Architecture::TricoreTc29x), rest)
                }
                Some("--raw-toy-be-32") if command == "lift" => {
                    (Input::Raw(number(value)?, Architecture::ToyBe32), rest)
                }
                Some("--raw-toy-be-32-posstack") if command == "lift" => (
                    Input::Raw(number(value)?, Architecture::ToyBe32PosStack),
                    rest,
                ),
                Some("--raw-toy-le-32") if command == "lift" => {
                    (Input::Raw(number(value)?, Architecture::ToyLe32), rest)
                }
                Some("--raw-toy-be-32-wordsize2") if command == "lift" => (
                    Input::Raw(number(value)?, Architecture::ToyBe32WordSize2),
                    rest,
                ),
                Some("--raw-toy-le-32-wordsize2") if command == "lift" => (
                    Input::Raw(number(value)?, Architecture::ToyLe32WordSize2),
                    rest,
                ),
                Some("--raw-toy-be-64") if command == "lift" => {
                    (Input::Raw(number(value)?, Architecture::ToyBe64), rest)
                }
                Some("--raw-toy-be-64-harvard") if command == "lift" => (
                    Input::Raw(number(value)?, Architecture::ToyBe64Harvard),
                    rest,
                ),
                Some("--raw-toy-be-64-harvard-rev") if command == "lift" => (
                    Input::Raw(number(value)?, Architecture::ToyBe64HarvardRev),
                    rest,
                ),
                Some("--raw-toy-le-64") if command == "lift" => {
                    (Input::Raw(number(value)?, Architecture::ToyLe64), rest)
                }
                Some("--raw-toy-be-32-builder") if command == "lift" => (
                    Input::Raw(number(value)?, Architecture::ToyBe32Builder),
                    rest,
                ),
                Some("--raw-toy-le-32-builder") if command == "lift" => (
                    Input::Raw(number(value)?, Architecture::ToyLe32Builder),
                    rest,
                ),
                Some("--raw-toy-be-32-builder-align2") if command == "lift" => (
                    Input::Raw(number(value)?, Architecture::ToyBe32BuilderAlign2),
                    rest,
                ),
                Some("--raw-toy-le-32-builder-align2") if command == "lift" => (
                    Input::Raw(number(value)?, Architecture::ToyLe32BuilderAlign2),
                    rest,
                ),
                Some("--raw") => (Input::Raw(number(value)?, Architecture::X86_64), rest),
                Some("--pe-base") => (Input::PeBase(number(value)?), rest),
                Some("--fixup-base") => (Input::Fixups(number(value)?), rest),
                Some("--reloc-base") => (Input::Relocatable(number(value)?), rest),
                Some("--slice") => {
                    let index =
                        usize::try_from(number(value)?).map_err(|_| "slice index is too large")?;
                    (Input::Slice(index), rest)
                }
                _ => (Input::Auto, args),
            }
        }
        _ => (Input::Auto, args),
    };
    let (language, args) = match (command, args) {
        ("analyze" | "decompile", [flag, id, rest @ ..]) if flag == "--language" => (
            Some(id.to_str().ok_or("language ID is not valid UTF-8")?),
            rest,
        ),
        _ => (None, args),
    };
    let (convention, args) = match (command, args) {
        ("analyze" | "decompile", [flag, name, rest @ ..]) if flag == "--abi" => {
            let convention = match name.to_str() {
                Some("sysv-amd64") => CallingConvention::SysVAmd64,
                Some("msabi") => CallingConvention::MsAbi,
                Some("syscall") => CallingConvention::Syscall,
                Some("win64") => CallingConvention::Win64,
                Some("win64-thiscall") => CallingConvention::Win64Thiscall,
                Some("cdecl") => CallingConvention::Cdecl,
                Some("x86-cdecl") => CallingConvention::X86Cdecl,
                Some("x86-win32-cdecl") => CallingConvention::X86Win32Cdecl,
                Some("x86-cdeclf") => CallingConvention::X86CdeclF,
                Some("x86-stdcall") => CallingConvention::X86Stdcall,
                Some("x86-fastcall") => CallingConvention::X86Fastcall,
                Some("x86-thiscall") => CallingConvention::X86Thiscall,
                Some("x86-win32-auto") => CallingConvention::X86Win32Auto,
                Some("x86-regparm1") => CallingConvention::X86Regparm1,
                Some("x86-regparm2") => CallingConvention::X86Regparm2,
                Some("x86-regparm3") => CallingConvention::X86Regparm3,
                Some("x86-gcc-thiscall") => CallingConvention::X86GccThiscall,
                Some("x86-borland-fastcall") => CallingConvention::X86BorlandFastcall,
                Some("x86-borland-stdcall") => CallingConvention::X86BorlandStdcall,
                Some("x86-borland-cdecl") => CallingConvention::X86BorlandCdecl,
                Some("x86-borland-thiscall") => CallingConvention::X86BorlandThiscall,
                Some("x86-delphi-thiscall") => CallingConvention::X86DelphiThiscall,
                Some("x86-borland-auto") => CallingConvention::X86BorlandAuto,
                Some("x86-16-stdcall-near") => CallingConvention::X86_16StdcallNear,
                Some("x86-16-cdecl-near") => CallingConvention::X86_16CdeclNear,
                Some("x86-16-stdcall-far") => CallingConvention::X86_16StdcallFar,
                Some("x86-16-cdecl-far") => CallingConvention::X86_16CdeclFar,
                Some("x86-16-regcall") => CallingConvention::X86_16Regcall,
                Some("x86-16-thiscall") => CallingConvention::X86_16Thiscall,
                Some("thiscall") => CallingConvention::Thiscall,
                Some("stdcall") => CallingConvention::Stdcall,
                Some("aapcs64") => CallingConvention::Aapcs64,
                Some("go-abi-internal") => CallingConvention::GoAbiInternal,
                Some("go-thiscall") => CallingConvention::GoThiscall,
                Some("go-abi0") => CallingConvention::GoAbi0,
                Some("go-gcwrite-batch") => CallingConvention::GoGcWriteBatch,
                Some("go-gcwrite-buffered") => CallingConvention::GoGcWriteBuffered,
                Some("go-duffzero") => CallingConvention::GoDuffZero,
                Some("go-duffcopy") => CallingConvention::GoDuffCopy,
                Some("aapcs") => CallingConvention::Aapcs,
                Some("aapcs-softfp") => CallingConvention::AapcsSoftfp,
                Some("aapcs-softfp-thiscall") => CallingConvention::AapcsSoftfpThiscall,
                Some("apcs-gnu") => CallingConvention::ApcsGnu,
                Some("aapcs-win") => CallingConvention::AapcsWin,
                Some("aapcs-win-thiscall") => CallingConvention::AapcsWinThiscall,
                Some("process-entry") => CallingConvention::ProcessEntry,
                Some("riscv") => CallingConvention::Riscv,
                Some("mips-o32") => CallingConvention::MipsO32,
                Some("mips-o32-thiscall") => CallingConvention::MipsO32Thiscall,
                Some("mips-eabi") => CallingConvention::MipsEabi,
                Some("mips-eabi-thiscall") => CallingConvention::MipsEabiThiscall,
                Some("mips-o64") => CallingConvention::MipsO64,
                Some("mips-n32") => CallingConvention::MipsN32,
                Some("mips-n32-thiscall") => CallingConvention::MipsN32Thiscall,
                Some("mips64") => CallingConvention::Mips64,
                Some("ppc32") => CallingConvention::PowerPc32,
                Some("ppc32-mac") => CallingConvention::PowerPc32Mac,
                Some("ppc32-mac-thiscall") => CallingConvention::PowerPc32MacThiscall,
                Some("ppc64") => CallingConvention::PowerPc64,
                Some("ppc64-mac") => CallingConvention::PowerPc64Mac,
                Some("ppc64-mac-thiscall") => CallingConvention::PowerPc64MacThiscall,
                Some("msp430") => CallingConvention::Msp430,
                Some("sparc") => CallingConvention::Sparc,
                Some("sparc-nonwindow") => CallingConvention::SparcNonWindow,
                Some("loongarch") => CallingConvention::LoongArch,
                Some("ebpf") => CallingConvention::Ebpf,
                Some("superh") => CallingConvention::SuperH,
                Some("superh4") => CallingConvention::SuperH4,
                Some("v850") => CallingConvention::V850,
                Some("m68k") => CallingConvention::M68k,
                Some("m68k-thiscall") => CallingConvention::M68kThiscall,
                Some("m68k-register") => CallingConvention::M68kRegister,
                Some("m68k-register-thiscall") => CallingConvention::M68kRegisterThiscall,
                Some("m68k-standard") => CallingConvention::M68kStandard,
                Some("tricore") => CallingConvention::Tricore,
                Some("xtensa") => CallingConvention::Xtensa,
                Some("xtensa-call0") => CallingConvention::XtensaCall0,
                Some("nds32") => CallingConvention::Nds32,
                Some("pa-risc") => CallingConvention::PaRisc,
                Some("hexagon") => CallingConvention::Hexagon,
                Some("bpf") => CallingConvention::Bpf,
                Some("cr16-ptrcall2") => CallingConvention::Cr16Ptrcall2,
                Some("cr16-ptrcall") => CallingConvention::Cr16Ptrcall,
                Some("cr16-stdcall") => CallingConvention::Cr16Stdcall,
                Some("cr16-auto") => CallingConvention::Cr16Auto,
                Some("z80-asma") => CallingConvention::Z80AsmA,
                Some("z80-asmaf") => CallingConvention::Z80AsmAF,
                Some("z80-stdcall") => CallingConvention::Z80Stdcall,
                Some("m6502") => CallingConvention::M6502,
                Some("i8085") => CallingConvention::I8085,
                Some("m6805") => CallingConvention::M6805,
                Some("m6809") => CallingConvention::M6809,
                Some("hc05") => CallingConvention::Hc05,
                Some("hcs08") => CallingConvention::Hcs08,
                Some("hcs12-asma") => CallingConvention::Hcs12AsmA,
                Some("hcs12-longcall") => CallingConvention::Hcs12Longcall,
                Some("hcs12-xgate") => CallingConvention::Hcs12Xgate,
                Some("hcs12-auto") => CallingConvention::Hcs12Auto,
                Some("m16c60") => CallingConvention::M16c60,
                Some("m16c80") => CallingConvention::M16c80,
                Some("mcs96") => CallingConvention::Mcs96,
                Some("m8c-fastcall") => CallingConvention::M8cFastcall,
                Some("m8c-stdcall") => CallingConvention::M8cStdcall,
                Some("cp1600") => CallingConvention::Cp1600,
                Some("avr32") => CallingConvention::Avr32,
                Some("avr8-gcc") => CallingConvention::Avr8Gcc,
                Some("avr8-stackcall") => CallingConvention::Avr8Stackcall,
                Some("avr8-iar") => CallingConvention::Avr8Iar,
                Some("avr8-iar-thiscall") => CallingConvention::Avr8IarThiscall,
                Some("avr8-imgcraft") => CallingConvention::Avr8Imgcraft,
                Some("avr8-imgcraft-thiscall") => CallingConvention::Avr8ImgcraftThiscall,
                Some("i8048") => CallingConvention::I8048,
                Some("i8051") => CallingConvention::I8051,
                Some("i8051-archimedes-r7") => CallingConvention::I8051ArchimedesR7,
                Some("i8051-archimedes-a") => CallingConvention::I8051ArchimedesA,
                Some("i80251") => CallingConvention::I80251,
                Some("i80390") => CallingConvention::I80390,
                Some("cip51") => CallingConvention::Cip51,
                Some("mx51-s3") => CallingConvention::Mx51S3,
                Some("mx51-s2p1") => CallingConvention::Mx51S2p1,
                Some("pic12") => CallingConvention::Pic12,
                Some("pic16c5x") => CallingConvention::Pic16C5x,
                Some("pic16") => CallingConvention::Pic16,
                Some("pic17") => CallingConvention::Pic17,
                Some("pic18") => CallingConvention::Pic18,
                Some("pic24-fastcall") => CallingConvention::Pic24Fastcall,
                Some("pic24-stdcall") => CallingConvention::Pic24Stdcall,
                Some("toy") => CallingConvention::Toy,
                Some("toy-stackcall") => CallingConvention::ToyStackcall,
                Some("dalvik") => CallingConvention::Dalvik,
                Some("jvm") => CallingConvention::Jvm,
                _ => {
                    return Err(
                        "expected --abi sysv-amd64, --abi win64, --abi x86-cdecl, --abi x86-stdcall, --abi x86-fastcall, --abi x86-thiscall, --abi thiscall, --abi aapcs64, --abi aapcs, --abi riscv, --abi mips-o32, --abi mips64, --abi ppc32, --abi ppc64, --abi msp430, --abi sparc, --abi sparc-nonwindow or --abi loongarch"
                            .into(),
                    );
                }
            };
            (Some(convention), rest)
        }
        _ => (None, args),
    };
    let (mode, args) = match (command, args) {
        ("analyze", [flag, rest @ ..])
            if flag == "--ssa"
                || flag == "--frame"
                || flag == "--signature"
                || flag == "--storage"
                || flag == "--structure"
                || flag == "--types"
                || flag == "--expressions"
                || flag == "--statements"
                || flag == "--c" =>
        {
            (flag.to_str(), rest)
        }
        ("analyze" | "callgraph", [flag, rest @ ..]) if flag == "--dot" => (flag.to_str(), rest),
        ("load-config", [flag, rest @ ..]) if flag == "--tables" => (flag.to_str(), rest),
        ("imports", [flag, rest @ ..]) if flag == "--delay" || flag == "--bound" => {
            (flag.to_str(), rest)
        }
        _ => (None, args),
    };
    let (path, read) = match (command, args) {
        (
            "info" | "symbols" | "relocations" | "imports" | "tls" | "debug" | "resources" | "clr"
            | "exceptions" | "load-config" | "certificates",
            [path],
        ) => (path, None),
        ("analyze" | "lift", [path, _]) => (path, None),
        ("callgraph" | "decompile", [path] | [path, _]) => (path, None),
        ("read", [path, address, len]) => {
            let address_str = address.to_str().ok_or("address is not valid UTF-8")?;
            let (space, address) = if let Some((space, offset)) = address_str.split_once(':') {
                (
                    u32::try_from(parse_number(space)?).map_err(|_| "space ID is too large")?,
                    parse_number(offset)?,
                )
            } else {
                (0, number(address)?)
            };
            let len = number(len)?;
            if len > MAX_READ as u64 {
                return Err("read length exceeds 1 MiB".into());
            }
            (path, Some((space, address, len as usize)))
        }
        _ => return Err(USAGE.into()),
    };
    let bytes = std::fs::read(path)
        .map_err(|err| format!("{}: {err}", std::path::Path::new(path).display()))?;
    match command {
        "resources" => {
            if let Some(root) = Pe::parse_recovering(&bytes)?.resources(&bytes)? {
                print_resources(out, &root, &mut String::new())?;
            }
            return Ok(());
        }
        "exceptions" => {
            for entry in Pe::parse_recovering(&bytes)?
                .exception_entries(&bytes)?
                .unwrap_or_default()
            {
                match entry {
                    PeExceptionEntry::X64 {
                        begin_rva,
                        end_rva,
                        unwind_rva,
                    } => writeln!(
                        out,
                        "begin_rva={begin_rva:#x} end_rva={end_rva:#x} unwind_rva={unwind_rva:#x}"
                    )?,
                    PeExceptionEntry::Arm {
                        begin_rva,
                        unwind_data,
                    } => writeln!(out, "begin_rva={begin_rva:#x} unwind_data={unwind_data:#x}")?,
                }
            }
            return Ok(());
        }
        "debug" => {
            for entry in Pe::parse_recovering(&bytes)?
                .debug_entries(&bytes)?
                .unwrap_or_default()
            {
                writeln!(
                    out,
                    "type={} timestamp={:#x} version={}.{} characteristics={:#x} size={} rva={:#x} offset={:#x}",
                    entry.debug_type,
                    entry.timestamp,
                    entry.major_version,
                    entry.minor_version,
                    entry.characteristics,
                    entry.size,
                    entry.rva,
                    entry.file_offset
                )?;
            }
            return Ok(());
        }
        "certificates" => {
            for entry in Pe::parse_recovering(&bytes)?.certificates(&bytes)? {
                writeln!(
                    out,
                    "offset={:#x} length={} revision={:#x} type={:#x}",
                    entry.file_offset, entry.length, entry.revision, entry.certificate_type
                )?;
            }
            return Ok(());
        }
        "clr" => {
            if let Some(clr) = Pe::parse_recovering(&bytes)?.clr(&bytes)? {
                writeln!(out, "runtime={}.{}", clr.runtime.0, clr.runtime.1)?;
                writeln!(out, "flags={:#x}", clr.flags)?;
                writeln!(out, "entry_point={:#x}", clr.entry_point)?;
                writeln!(out, "version={}", name(clr.version))?;
                for (i, stream) in clr.streams.iter().enumerate() {
                    writeln!(
                        out,
                        "stream:{i}={} offset={:#x} size={}",
                        name(stream.name),
                        stream.offset,
                        stream.data.len()
                    )?;
                    if let Some(rows) = stream.row_counts()? {
                        for (id, count) in rows {
                            writeln!(out, "rows:{i}:{id}={count}")?;
                        }
                    }
                }
            }
            return Ok(());
        }
        "load-config" if mode == Some("--tables") => {
            if let Some(config) = Pe::parse_recovering(&bytes)?.load_config_tables(&bytes)? {
                for table in config.tables {
                    for (i, (rva, extra)) in table.entries().enumerate() {
                        write!(out, "{}:{i}={rva:#x}", table.name)?;
                        for byte in extra {
                            write!(out, " {byte:02x}")?;
                        }
                        writeln!(out)?;
                    }
                }
                for (i, va) in config.lock_prefixes.iter().enumerate() {
                    writeln!(out, "lock_prefix:{i}={va:#x}")?;
                }
                for (i, record) in config.dynamic_relocations.iter().enumerate() {
                    writeln!(
                        out,
                        "dynamic:{i}=symbol={:#x} size={}",
                        record.symbol,
                        record.fixups.len()
                    )?;
                }
            }
            return Ok(());
        }
        "load-config" => {
            if let Some(config) = Pe::parse_recovering(&bytes)?.load_config(&bytes)? {
                for (name, value) in config.fields {
                    writeln!(out, "{name}={value:#x}")?;
                }
            }
            return Ok(());
        }
        "tls" if bytes.starts_with(b"MZ") => return print_pe_tls(out, &bytes),
        "tls" => return Err("tls requires a PE file".into()),
        "imports" if bytes.starts_with(b"MZ") => {
            return match mode {
                Some("--delay") => print_pe_delay_imports(out, &bytes),
                Some("--bound") => print_pe_bound_imports(out, &bytes),
                _ => print_pe_imports(out, &bytes),
            };
        }
        "imports" => return Err("imports requires a PE file".into()),
        "symbols" if bytes.starts_with(b"MZ") => return print_pe_symbols(out, &bytes),
        "symbols" => return print_symbols(out, &Elf::parse(&bytes)?),
        "relocations" if bytes.starts_with(b"MZ") => return print_pe_relocations(out, &bytes),
        "relocations" => return print_relocations(out, &Elf::parse(&bytes)?),
        _ => {}
    }
    let program = match input {
        Input::Raw(base, _) => Program::from_raw(&bytes, base)?,
        Input::PeBase(base) => Program::from_pe_at(&bytes, base)?,
        Input::Fixups(base) => Program::from_elf_relocated(&bytes, base)?,
        Input::Relocatable(base) => Program::from_elf_at(&bytes, base)?,
        Input::Slice(index) => {
            let universal = Universal::parse(&bytes)?;
            let program = Program::from_macho_slice(&universal, index)?;
            if read.is_none() && command != "lift" {
                writeln!(
                    out,
                    "Universal Mach-O slice [{index}] at container offset {:#x} (mapped file offsets are slice-relative)",
                    universal.arches[index].offset
                )?;
            }
            program
        }
        Input::Auto if is_universal(&bytes) => {
            let universal = Universal::parse(&bytes)?;
            if matches!(command, "analyze" | "callgraph" | "decompile") {
                return Err(format!("{command} requires a thin Mach-O image").into());
            }
            if read.is_some() || command == "lift" {
                return Err(
                    format!("{command} requires --slice INDEX for universal Mach-O").into(),
                );
            }
            return Ok(universal_info(out, &universal)?);
        }
        Input::Auto => Program::from_bytes(&bytes)?,
    };
    let language = language.or(match input {
        Input::Raw(_, Architecture::X86_16Real) => Some("x86:LE:16:Real Mode"),
        Input::Raw(_, Architecture::X86_16Protected) => Some("x86:LE:16:Protected Mode"),
        Input::Raw(_, Architecture::X86_32Smm) => Some("x86:LE:32:System Management Mode"),
        _ => None,
    });
    let analyze = |entry| match (language, convention) {
        (Some(id), cc) => analysis::analyze_with_language(&program, entry, id, cc),
        (None, Some(abi)) => analysis::analyze_with_convention(&program, entry, abi),
        (None, None) => analysis::analyze(&program, entry),
    };
    if command == "lift" {
        use ferrodora::analysis::{lift, lift_raw};
        let pc = number(&args[1])?;
        match input {
            Input::Raw(_, arch) => lift_raw(&program, pc, arch),
            _ => lift(&program, pc),
        }?
        .write_lift(out)?;
    } else if matches!(command, "callgraph" | "decompile") {
        let root = match args.get(1) {
            Some(address) => number(address)?,
            None => image_entry(&program, command)?,
        };
        if command == "decompile" {
            let function = analyze(root)?;
            function.write_c(out)?;
            return Ok(());
        }
        let graph = ferrodora::analysis::discover(&program, root)?;
        if mode == Some("--dot") {
            graph.write_dot(out)?;
        } else {
            graph.write(out)?;
        }
    } else if command == "analyze" {
        let function = analyze(number(&args[1])?)?;
        if mode == Some("--dot") {
            function.write_dot(out)?;
        } else if mode == Some("--ssa") {
            function.ssa.write(out)?;
        } else if mode == Some("--frame") {
            function.frame.write(out)?;
        } else if mode == Some("--c") {
            function.write_c(out)?;
        } else if mode == Some("--statements") {
            function.statements().write(out)?;
        } else if mode == Some("--types") {
            function.types().write(out)?;
        } else if mode == Some("--expressions") {
            function.expressions().write(out)?;
        } else if mode == Some("--structure") {
            function.structure().write(out)?;
        } else if mode == Some("--storage") {
            function.write_storage(out)?;
        } else if mode == Some("--signature") {
            let signature = function
                .signature
                .as_ref()
                .ok_or("no calling convention metadata for this architecture")?;
            signature.write(out)?;
        } else {
            function.write(out)?;
        }
    } else if let Some((space, address, len)) = read {
        for (row, chunk) in program
            .memory
            .read_in_space(space, address, len)?
            .chunks(16)
            .enumerate()
        {
            if space != 0 {
                write!(out, "{space}:")?;
            }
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
