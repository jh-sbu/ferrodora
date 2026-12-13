// Export the shared facts selected by the parity runner.
// @category Ferrodora
import ghidra.app.script.GhidraScript;
import ghidra.program.model.symbol.Symbol;
import java.io.PrintWriter;
import java.io.File;
import java.nio.file.AccessMode;
import ghidra.app.util.bin.FileByteProvider;
import ghidra.app.util.bin.format.pe.BoundImportDataDirectory;
import ghidra.app.util.bin.format.pe.DelayImportDataDirectory;
import ghidra.app.util.bin.format.pe.OptionalHeader;
import ghidra.app.util.bin.format.pe.PortableExecutable;
import ghidra.app.util.bin.format.pe.TLSDataDirectory;
import ghidra.app.util.bin.format.pe.BaseRelocationDataDirectory;
import ghidra.app.util.bin.format.pe.DebugDataDirectory;
import ghidra.app.util.bin.format.pe.ResourceDataDirectory;
import java.util.List;
import ghidra.app.plugin.core.reloc.Pe32RelocationFixupHandler;
import ghidra.app.plugin.core.reloc.Pe64RelocationFixupHandler;
import ghidra.app.util.bin.format.pe.COMDescriptorDataDirectory;
import ghidra.app.util.bin.format.pe.SecurityDataDirectory;
import ghidra.app.util.bin.format.pe.LoadConfigDataDirectory;

public class ExportFacts extends GhidraScript {
    public void run() throws Exception {
        String[] args = getScriptArgs();
        try (PrintWriter out = new PrintWriter(args[1], "UTF-8")) {
            if (args[0].equals("raw")) {
                bytes(out, 0x1000, 6);
            } else if (args[0].equals("elf")) {
                bytes(out, 0x400000, 2);
                bytes(out, 0x401000, 4);
                for (String name : new String[] {"_start", "payload"}) {
                    List<Symbol> symbols = currentProgram.getSymbolTable().getGlobalSymbols(name);
                    if (symbols.size() != 1) throw new Exception("Expected one global symbol " + name);
                    out.printf("symbol:%s=%x%n", name, symbols.get(0).getAddress().getOffset());
                }
            } else if (List.of("avr", "msp430", "pic30", "ppc").contains(args[0])) {
                for (String name : new String[] {".text", ".text.second", ".data", ".bss"}) {
                    var block = currentProgram.getMemory().getBlock(name);
                    if (block == null) throw new Exception("Missing block " + name);
                    var address = block.getStart();
                    out.printf("block:%s=%s:%x%n", name, address.getAddressSpace().getName(), address.getOffset());
                    out.printf("size:%s=%x%n", name, block.getSize());
                    out.printf("permissions:%s=%s%s%s%n", name, block.isRead() ? "r" : "-",
                        block.isWrite() ? "w" : "-", block.isExecute() ? "x" : "-");
                    if (name.equals(".bss")) continue;
                    out.printf("content:%s=", name);
                    for (int i = 0; i < 2; i++) out.printf("%02x", currentProgram.getMemory().getByte(address.add(i)) & 0xff);
                    out.println();
                }
            } else if (args[0].equals("exports")) {
                for (String name : new String[] {"alpha", "beta"}) {
                    List<Symbol> symbols = currentProgram.getSymbolTable().getGlobalSymbols(name);
                    if (symbols.size() != 1) throw new Exception("Expected one global symbol " + name);
                    out.printf("symbol:%s=%x%n", name, symbols.get(0).getAddress().getOffset() - currentProgram.getImageBase().getOffset());
                }
            } else if (args[0].equals("certificates")) {
                try (var provider = new FileByteProvider(
                        new File(currentProgram.getExecutablePath()), null, AccessMode.READ)) {
                    var pe = new PortableExecutable(provider, PortableExecutable.SectionLayout.FILE);
                    var dirs = pe.getNTHeader().getOptionalHeader().getDataDirectories();
                    var directory = (SecurityDataDirectory) dirs[4];
                    long offset = Integer.toUnsignedLong(directory.getVirtualAddress());
                    int index = 0;
                    for (var record : directory.getCertificate()) {
                        out.printf("certificates:%d=offset=0x%x length=%d revision=0x%x type=0x%x%n",
                            index++, offset, record.getLength(), record.getRevision(), record.getType());
                        offset += (record.getLength() + 7L) & ~7L;
                    }
                }
            } else if (args[0].equals("clr")) {
                try (var provider = new FileByteProvider(
                        new File(currentProgram.getExecutablePath()), null, AccessMode.READ)) {
                    var pe = new PortableExecutable(provider, PortableExecutable.SectionLayout.FILE, true, true);
                    var dirs = pe.getNTHeader().getOptionalHeader().getDataDirectories();
                    var header = ((COMDescriptorDataDirectory) dirs[14]).getHeader();
                    var root = header.getMetadata().getMetadataRoot();
                    out.printf("runtime=%d.%d%n", header.getMajorRuntimeVersion(), header.getMinorRuntimeVersion());
                    out.printf("flags=0x%x%nentry_point=0x%x%n", header.getFlags(), header.getEntryPointToken());
                    out.printf("version=%s%n", root.getVersion().trim());
                    int index = 0;
                    for (var stream : root.getStreamHeaders()) {
                        out.printf("stream:%d=%s offset=0x%x size=%d%n", index++, stream.getName(),
                            stream.getOffset(), stream.getSize());
                    }
                }
            } else if (args[0].equals("nested")) {
                var memory = currentProgram.getMemory();
                var config = currentProgram.getImageBase().add(0x1040);
                String[] names = { "se_handler_table", "guard_cf_function_table",
                    "guard_address_taken_iat_entry_table", "guard_long_jump_target_table",
                    "guard_eh_continuation_table" };
                int[] offsets = { 64, 80, 104, 112, 164 };
                for (int t = 0; t < names.length; t++) {
                    var field = config.add(offsets[t]);
                    var table = toAddr(memory.getInt(field));
                    int count = memory.getInt(field.add(4));
                    int extra = t == 1 ? memory.getInt(config.add(88)) >>> 28 : 0;
                    for (int i = 0; i < count; i++) {
                        var row = table.add(i * (4 + extra));
                        out.printf("%s:%d=0x%x", names[t], i, memory.getInt(row));
                        for (int j = 0; j < extra; j++) out.printf(" %02x", memory.getByte(row.add(4+j)));
                        out.println();
                    }
                }
                var locks = toAddr(memory.getInt(config.add(32)));
                out.printf("lock_prefix:0=0x%x%n", memory.getInt(locks));
            } else if (args[0].startsWith("config")) {
                try (var provider = new FileByteProvider(
                        new File(currentProgram.getExecutablePath()), null, AccessMode.READ)) {
                    var pe = new PortableExecutable(provider, PortableExecutable.SectionLayout.FILE);
                    var dirs = pe.getNTHeader().getOptionalHeader().getDataDirectories();
                    var config = ((LoadConfigDataDirectory) dirs[10]).getLoadConfigDirectory();
                    out.printf("size=0x%x%n", config.getSize());
                    out.printf("critical_section_default_timeout=0x%x%n", config.getCriticalSectionDefaultTimeout());
                    out.printf("se_handler_table=0x%x%n", config.getSeHandlerTable());
                    out.printf("se_handler_count=0x%x%n", config.getSeHandlerCount());
                    out.printf("guard_cf_function_count=0x%x%n", config.getCfgFunctionCount());
                    out.printf("guard_cf_function_table=0x%x%n", config.getCfgFunctionTablePointer());
                }
            } else if (args[0].equals("tables")) {
                peTables(out);
            } else if (args[0].equals("fixups")) {
                bytes(out, 0x10000, 16);
            } else if (args[0].equals("partial")) {
                bytes(out, 0x401020, 4);
            } else if (args[0].startsWith("rebase")) {
                boolean wide = args[0].equals("rebase64");
                var handler = wide ? new Pe64RelocationFixupHandler() : new Pe32RelocationFixupHandler();
                var oldBase = currentProgram.getImageBase();
                var base = toAddr(wide ? 0x130000000L : 0x500000L);
                currentProgram.setImageBase(base, true);
                var entries = currentProgram.getRelocationTable().getRelocations();
                int count = 0;
                while (entries.hasNext()) {
                    var entry = entries.next();
                    if (entry.getType() != (wide ? 10 : 3) ||
                        !handler.processRelocation(currentProgram, entry, oldBase, base))
                        throw new Exception("Unexpected PE relocation");
                    count++;
                }
                if (count != 2) throw new Exception("Expected two PE fixups");
                bytes(out, base.getOffset() + 0x1010, wide ? 16 : 8);
            } else if (args[0].equals("metadata")) {
                peMetadata(out);
            } else if (args[0].equals("tls")) {
                peTls(out);
            } else if (args[0].equals("imports")) {
                peImports(out);
            } else if (args[0].equals("short") || args[0].equals("oversized")) {
                bytes(out, 0x401000, 8);
            } else if (args[0].equals("pe")) {
                bytes(out, 0x401000, 4);
            } else if (args[0].equals("macho")) {
                bytes(out, 0x2000, 4);
            } else if (args[0].startsWith("fat")) {
                long address = args[0].equals("fat0") || args[0].equals("fat64-1") ? 0x2000 : 0x3000;
                bytes(out, address, 4);
                var block = currentProgram.getMemory().getBlock(toAddr(address));
                if (block == null) throw new Exception("Missing mapped Mach-O block");
                String permissions = (block.isRead() ? "r" : "-") + (block.isWrite() ? "w" : "-") + (block.isExecute() ? "x" : "-");
                out.printf("block=%x:%x:%s%n", block.getStart().getOffset(), block.getEnd().getOffset(), permissions);
            } else throw new Exception("Unknown fixture " + args[0]);
            out.println("END");
            if (out.checkError()) throw new Exception("Failed writing facts");
        }
    }
    private void peTables(PrintWriter out) throws Exception {
        try (var provider = new FileByteProvider(
                new File(currentProgram.getExecutablePath()), null, AccessMode.READ)) {
            var pe = new PortableExecutable(provider, PortableExecutable.SectionLayout.FILE);
            var dirs = pe.getNTHeader().getOptionalHeader().getDataDirectories();
            var resources = (ResourceDataDirectory) dirs[OptionalHeader.IMAGE_DIRECTORY_ENTRY_RESOURCE];
            int index = 0;
            for (var type : resources.getRootDirectory().getEntries()) {
                for (var name : type.getSubDirectory().getEntries()) {
                    for (var language : name.getSubDirectory().getEntries()) {
                        var data = language.getData();
                        out.printf("resources:%d=path=%d/\"%s\"/%d rva=0x%x size=%d code_page=%d reserved=0x%x%n",
                            index++, type.getId(), name.getDirectoryString().getNameString(), language.getId(),
                            data.getOffsetToData(), data.getSize(), data.getCodePage(), data.getReserved());
                    }
                }
            }
            var exceptions = dirs[OptionalHeader.IMAGE_DIRECTORY_ENTRY_EXCEPTION];
            var start = currentProgram.getImageBase().add(exceptions.getVirtualAddress());
            for (int offset = 0; offset < exceptions.getSize(); offset += 12) {
                var record = getDataAt(start.add(offset));
                if (record == null || record.getLength() != 12 || record.getNumComponents() != 3)
                    throw new Exception("Missing runtime function at " + start.add(offset));
                out.printf("exceptions:%d=begin_rva=0x%x end_rva=0x%x unwind_rva=0x%x%n",
                    offset / 12, record.getComponent(0).getInt(0), record.getComponent(1).getInt(0),
                    record.getComponent(2).getInt(0));
            }
        }
    }
    private void peMetadata(PrintWriter out) throws Exception {
        try (var provider = new FileByteProvider(
                new File(currentProgram.getExecutablePath()), null, AccessMode.READ)) {
            var pe = new PortableExecutable(provider, PortableExecutable.SectionLayout.FILE);
            var dirs = pe.getNTHeader().getOptionalHeader().getDataDirectories();
            var debug = (DebugDataDirectory) dirs[OptionalHeader.IMAGE_DIRECTORY_ENTRY_DEBUG];
            int index = 0;
            for (var d : debug.getParser().getDebugDirectories()) {
                out.printf("debug:%d=type=%d timestamp=0x%x version=%d.%d characteristics=0x%x size=%d rva=0x%x offset=0x%x%n",
                    index++, d.getType(), d.getTimeDateStamp(), d.getMajorVersion(), d.getMinorVersion(),
                    d.getCharacteristics(), d.getSizeOfData(), d.getAddressOfRawData(), d.getPointerToRawData());
            }
            var reloc = (BaseRelocationDataDirectory) dirs[OptionalHeader.IMAGE_DIRECTORY_ENTRY_BASERELOC];
            index = 0;
            for (var block : reloc.getBaseRelocations()) {
                for (int i = 0; i < block.getCount(); i++) {
                    out.printf("relocations:%d=0x%08x type=0x%x%n", index++,
                        block.getVirtualAddress() + block.getOffset(i), block.getType(i));
                }
            }
        }
    }
    private void peTls(PrintWriter out) throws Exception {
        try (var provider = new FileByteProvider(
                new File(currentProgram.getExecutablePath()), null, AccessMode.READ)) {
            var pe = new PortableExecutable(provider, PortableExecutable.SectionLayout.FILE);
            var directories = pe.getNTHeader().getOptionalHeader().getDataDirectories();
            var dir = (TLSDataDirectory) directories[OptionalHeader.IMAGE_DIRECTORY_ENTRY_TLS];
            var tls = dir.getTLSDirectory();
            out.printf("tls:0=raw_start_va=0x%x raw_end_va=0x%x index_va=0x%x callbacks_va=0x%x zero_fill=%d characteristics=0x%x%n",
                tls.getStartAddressOfRawData(), tls.getEndAddressOfRawData(), tls.getAddressOfIndex(),
                tls.getAddressOfCallBacks(), tls.getSizeOfZeroFill(), tls.getCharacteristics());
            var table = toAddr(tls.getAddressOfCallBacks());
            for (int i = 0; i < 3; i++) {
                int va = currentProgram.getMemory().getInt(table.add(i * 4));
                if ((va == 0) != (i == 2)) throw new Exception("Unexpected TLS callback count");
                if (va != 0) out.printf("tls:%d=callback_va=0x%x%n", i + 1, va);
            }
        }
    }
    private void peImports(PrintWriter out) throws Exception {
        try (var provider = new FileByteProvider(
                new File(currentProgram.getExecutablePath()), null, AccessMode.READ)) {
            var pe = new PortableExecutable(provider, PortableExecutable.SectionLayout.FILE);
            var directories = pe.getNTHeader().getOptionalHeader().getDataDirectories();
            var boundDir = (BoundImportDataDirectory)
                directories[OptionalHeader.IMAGE_DIRECTORY_ENTRY_BOUND_IMPORT];
            var bound = boundDir.getBoundImportDescriptors();
            if (bound.length != 1 || bound[0].getNumberOfModuleForwarderRefs() != 1)
                throw new Exception("Unexpected bound import count");
            var forwarder = bound[0].getBoundImportForwarderRef(0);
            out.printf("bound:0=dll=%s timestamp=0x%x forwarder=%s forwarder_timestamp=0x%x%n",
                bound[0].getModuleName(), bound[0].getTimeDateStamp(),
                forwarder.getModuleName(), forwarder.getTimeDateStamp());
            var delayDir = (DelayImportDataDirectory)
                directories[OptionalHeader.IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT];
            var delay = delayDir.getDelayImportDescriptors();
            if (delay.length != 1) throw new Exception("Unexpected delay descriptor count");
            var descriptor = delay[0];
            var thunks = descriptor.getThunksINT();
            if (thunks.size() != 3 || thunks.get(2).getAddressOfData() != 0)
                throw new Exception("Unexpected delay thunk count");
            for (int i = 0; i < 2; i++) {
                var thunk = thunks.get(i);
                out.printf("delay:%d=dll=%s timestamp=0x%x iat_rva=0x%x", i,
                    descriptor.getDLLName(), descriptor.getTimeStamp(), descriptor.getAddressOfIAT() + 4 * i);
                if (thunk.isOrdinal()) out.printf(" ordinal=%d%n", thunk.getOrdinal());
                else {
                    var named = thunk.getImportByName();
                    out.printf(" hint=%d %s%n", Short.toUnsignedInt(named.getHint()), named.getName());
                }
            }
        }
    }
    private void bytes(PrintWriter out, long address, int length) throws Exception {
        out.printf("bytes:%x:%d=", address, length);
        for (int i = 0; i < length; i++)
            out.printf("%02x", currentProgram.getMemory().getByte(toAddr(address + i)) & 0xff);
        out.println();
    }
}
