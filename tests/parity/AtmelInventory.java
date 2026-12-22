// Enumerate the installed Atmel AVR8 and AVR32 compiler specs and smoke-test each selectable convention.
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

public class AtmelInventory extends GhidraScript {
    // AVR8 `ret` (0x9508, little-endian).
    private static final byte[] AVR8_RET = new byte[] {0x08, (byte) 0x95};
    // AVR32 `retal r12` (0x5efc, big-endian).
    private static final byte[] AVR32_RET = new byte[] {0x5e, (byte) 0xfc};

    private static byte[] returnStub(String languageId) {
        return languageId.startsWith("avr32:") ? AVR32_RET : AVR8_RET;
    }

    private void probe(ProgramDB program, Address base, byte[] ret) throws Exception {
        // Give each convention a distinct entry so no cached function can satisfy another probe.
        var models = program.getCompilerSpec().getCallingConventions();
        int tx = program.startTransaction("Create return stubs");
        try {
            var memory = program.getMemory();
            var bytes = new byte[models.length * ret.length];
            for (int i = 0; i < models.length; i++)
                System.arraycopy(ret, 0, bytes, i * ret.length, ret.length);
            memory.createInitializedBlock("code", base, bytes.length, (byte) 0, monitor, false)
                .setExecute(true);
            memory.setBytes(base, bytes);
            var dis = Disassembler.getDisassembler(program, monitor, null);
            for (int i = 0; i < models.length; i++) {
                var entry = base.add(i * (long) ret.length);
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
                var function = program.getFunctionManager().getFunctionAt(base.add(i * (long) ret.length));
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
        var cspecName = Path.of(description.getSource()).getFileName().toString();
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

            var langId = language.getLanguageID().toString();
            // Byte offset 0x200 is word address code:0x100 on AVR8 (clear of Xmega vectors up to 0x00f8)
            // and RAM:0x200 on AVR32.
            var base = ram.getAddress(0x200L);
            probe(program, base, returnStub(langId));
            var context = new StringJoiner(",").setEmptyValue("-");
            for (var reg : language.getContextRegisters()) {
                if (reg.isBaseRegister()) continue;
                var value = program.getProgramContext().getValue(reg, base, false);
                if (value != null) context.add(reg.getName() + "=" + value);
            }
            var dataEndian = language.isBigEndian() ? "big" : "little";
            var instrEndian = language.getLanguageDescription().getInstructionEndian().isBigEndian()
                ? "big" : "little";
            var endian = dataEndian.equals(instrEndian) ? dataEndian : dataEndian + ",instr=" + instrEndian;
            return String.join("\t", langId, id.toString(), cspecName,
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
            var id = description.getLanguageID().toString();
            if (!id.startsWith("avr8:") && !id.startsWith("avr32:")) continue;
            var language = service.getLanguage(description.getLanguageID());
            for (var compiler : language.getCompatibleCompilerSpecDescriptions())
                rows.add(inspect(language, compiler));
        }
        Collections.sort(rows);
        rows.add(0, "language\tcompiler\tcspec\tendian\tcontext\tmemory\tsp\tstack_bits\t" +
            "pointer_bits\tdefault\tprototypes\taliases\tresolvers");
        Files.write(Path.of(getScriptArgs()[0]), rows);
    }
}
