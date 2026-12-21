// Enumerate the installed MIPS compiler specs and smoke-test each selectable convention.
// @category Ferrodora
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.script.GhidraScript;
import ghidra.program.database.ProgramDB;
import ghidra.program.disassemble.Disassembler;
import ghidra.program.model.address.Address;
import ghidra.program.model.lang.CompilerSpecDescription;
import ghidra.program.model.lang.Language;
import ghidra.program.model.lang.PrototypeModelMerged;
import ghidra.program.model.symbol.SourceType;
import ghidra.program.util.DefaultLanguageService;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Collections;
import java.util.StringJoiner;

public class MipsInventory extends GhidraScript {
    // Pre-R6 `jr ra; nop` (0x03e00008, 0x00000000), R6 `jr ra; nop` (0x03e00009, 0x00000000),
    // and MIPS16e `jrc ra` (0xe8a0).
    private static final byte[] MIPS_RET_BE = new byte[] {0x03, (byte) 0xe0, 0x00, 0x08, 0x00, 0x00, 0x00, 0x00};
    private static final byte[] MIPS_RET_LE = new byte[] {0x08, 0x00, (byte) 0xe0, 0x03, 0x00, 0x00, 0x00, 0x00};
    private static final byte[] R6_RET_BE = new byte[] {0x03, (byte) 0xe0, 0x00, 0x09, 0x00, 0x00, 0x00, 0x00};
    private static final byte[] R6_RET_LE = new byte[] {0x09, 0x00, (byte) 0xe0, 0x03, 0x00, 0x00, 0x00, 0x00};
    private static final byte[] MIPS16E_RET_BE = new byte[] {(byte) 0xe8, (byte) 0xa0};
    private static final byte[] MIPS16E_RET_LE = new byte[] {(byte) 0xa0, (byte) 0xe8};

    private byte[] returnStub(ProgramDB program, Address base) {
        var language = program.getLanguage();
        var ctx = program.getProgramContext();
        var isaReg = language.getRegister("ISA_MODE");
        var isa = isaReg == null ? null : ctx.getValue(isaReg, base, false);
        var rel6Reg = language.getRegister("REL6");
        var rel6 = rel6Reg == null ? null : ctx.getValue(rel6Reg, base, false);
        boolean big = language.getLanguageDescription().getInstructionEndian().isBigEndian();
        if (isa != null && isa.intValue() == 1) return big ? MIPS16E_RET_BE : MIPS16E_RET_LE;
        if (rel6 != null && rel6.intValue() == 1) return big ? R6_RET_BE : R6_RET_LE;
        return big ? MIPS_RET_BE : MIPS_RET_LE;
    }

    private void probe(ProgramDB program, Address base) throws Exception {
        // Give each convention a distinct entry so no cached function can satisfy another probe.
        var models = program.getCompilerSpec().getCallingConventions();
        var stub = returnStub(program, base);
        int tx = program.startTransaction("Create return stubs");
        try {
            var memory = program.getMemory();
            var bytes = new byte[models.length * stub.length];
            for (int i = 0; i < models.length; i++)
                System.arraycopy(stub, 0, bytes, i * stub.length, stub.length);
            memory.createInitializedBlock("code", base, bytes.length, (byte) 0, monitor, false)
                .setExecute(true);
            memory.setBytes(base, bytes);
            var dis = Disassembler.getDisassembler(program, monitor, null);
            for (int i = 0; i < models.length; i++) {
                var entry = base.add(i * (long) stub.length);
                var name = models[i].getName();
                var body = dis.disassemble(entry, null);
                var function = program.getFunctionManager().createFunction(
                    "probe_" + i, entry, body, SourceType.USER_DEFINED);
                function.setCallingConvention(name);
                if (!name.equals(function.getCallingConventionName()))
                    throw new Exception("Could not select " + name);
            }
        } finally {
            program.endTransaction(tx, true);
        }

        var decompiler = new DecompInterface();
        try {
            if (!decompiler.openProgram(program)) throw new Exception(decompiler.getLastMessage());
            for (int i = 0; i < models.length; i++) {
                var function = program.getFunctionManager().getFunctionAt(base.add(i * (long) stub.length));
                var result = decompiler.decompileFunction(function, 30, monitor);
                var name = models[i].getName();
                if (!result.decompileCompleted() || result.getDecompiledFunction() == null ||
                    result.getDecompiledFunction().getC().isBlank())
                    throw new Exception(name + ": " + result.getErrorMessage());
                var actual = result.getHighFunction().getFunctionPrototype().getModelName();
                if (!name.equals(actual))
                    throw new Exception("Expected " + name + ", got " + actual);
            }
        } finally {
            decompiler.dispose();
        }
    }

    private String inspect(Language language, CompilerSpecDescription description) throws Exception {
        var id = description.getCompilerSpecID();
        var spec = language.getCompilerSpecByID(id);
        var ram = language.getDefaultSpace();
        var program = new ProgramDB("probe", language, spec, this);
        try {
            var conventions = new StringJoiner(",");
            var aliases = new StringJoiner(",").setEmptyValue("-");
            var resolvers = new StringJoiner(",").setEmptyValue("-");
            for (var model : spec.getAllModels()) {
                if (model instanceof PrototypeModelMerged merged) {
                    var choices = new StringJoiner("+");
                    for (int i = 0; i < merged.numModels(); i++)
                        choices.add(merged.getModel(i).getName());
                    resolvers.add(model.getName() + "=" + choices);
                } else if (model.getAliasParent() != null) {
                    aliases.add(model.getName() + "=" + model.getAliasParent().getName());
                } else {
                    conventions.add(model.getName());
                }
            }

            var base = ram.getAddress(0x1000);
            probe(program, base);
            var context = new StringJoiner(",").setEmptyValue("-");
            for (String field : new String[] {"ISA_MODE", "RELP", "REL6", "PAIR_INSTRUCTION_FLAG"}) {
                var reg = language.getRegister(field);
                if (reg == null) continue;
                var value = program.getProgramContext().getValue(reg, base, false);
                if (value != null) context.add(field + "=" + value);
            }
            var dataEndian = language.isBigEndian() ? "big" : "little";
            var instrEndian = language.getLanguageDescription().getInstructionEndian().isBigEndian()
                ? "big" : "little";
            var endian = dataEndian.equals(instrEndian) ? dataEndian : dataEndian + ",instr=" + instrEndian;
            return String.join("\t", language.getLanguageID().toString(), id.toString(),
                Path.of(description.getSource()).getFileName().toString(),
                endian, context.toString(), ram.getName() + ":" + ram.getSize(),
                spec.getStackPointer().getName(),
                Integer.toString(spec.getStackSpace().getSize()),
                Integer.toString(spec.getDataOrganization().getPointerSize() * 8),
                spec.getDefaultCallingConvention().getName(), conventions.toString(),
                aliases.toString(), resolvers.toString());
        } catch (Exception e) {
            throw new Exception("Failed inventory for " + language.getLanguageID() + "/" + id, e);
        } finally {
            program.release(this);
        }
    }

    public void run() throws Exception {
        var service = DefaultLanguageService.getLanguageService();
        var rows = new ArrayList<String>();
        for (var description : service.getLanguageDescriptions(true)) {
            var id = description.getLanguageID();
            if (!id.toString().startsWith("MIPS:")) continue;
            var language = service.getLanguage(id);
            for (var compiler : language.getCompatibleCompilerSpecDescriptions())
                rows.add(inspect(language, compiler));
        }
        Collections.sort(rows);
        rows.add(0, "language\tcompiler\tcspec\tendian\tcontext\tmemory\tsp\tstack_bits\t" +
            "pointer_bits\tdefault\tprototypes\taliases\tresolvers");
        Files.write(Path.of(getScriptArgs()[0]), rows);
    }
}
