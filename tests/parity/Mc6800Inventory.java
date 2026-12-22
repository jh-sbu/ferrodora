// Enumerate the installed MC6800-module (6805, 6809, H6309) compiler specs and smoke-test each selectable convention.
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

public class Mc6800Inventory extends GhidraScript {
    // 6805 `RTS` (0x81, 1 byte) and 6809 / H6309 `RTS` (0x39, 1 byte).
    private static byte[] retBytes(String languageId) {
        if (languageId.startsWith("6805:")) return new byte[] {(byte) 0x81};
        if (languageId.startsWith("6809:") || languageId.startsWith("H6309:"))
            return new byte[] {(byte) 0x39};
        throw new IllegalArgumentException("Unexpected language: " + languageId);
    }

    private void probe(ProgramDB program, Address base, String langId, byte[] ret) throws Exception {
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
                if (langId.startsWith("6805:") && "__thiscall".equals(name)) {
                    // 6805.cspec defines only a 1-byte register input (A) and no stack input,
                    // so Ghidra cannot assign storage for the implicit 2-byte `this` pointer.
                    var err = result.getErrorMessage();
                    if (result.decompileCompleted() || err == null ||
                        !err.contains("Cannot assign parameter address"))
                        throw new Exception("Expected __thiscall parameter assignment failure, got: " + err);
                    continue;
                }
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
        var langId = language.getLanguageID().toString();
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

            var base = ram.getAddress(0x1000L);
            probe(program, base, langId, retBytes(langId));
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
            return String.join("\t", langId, id.toString(),
                Path.of(description.getSource()).getFileName().toString(),
                endian, context.toString(), ram.getName() + ":" + ram.getSize(),
                spec.getStackPointer().getName(),
                Integer.toString(spec.getStackSpace().getSize()),
                Integer.toString(spec.getDataOrganization().getPointerSize() * 8),
                spec.getDefaultCallingConvention().getName(), conventions.toString(),
                aliases.toString(), resolvers.toString());
        } catch (Exception e) {
            throw new Exception("Failed inventory for " + langId + "/" + id, e);
        } finally {
            program.release(this);
        }
    }

    public void run() throws Exception {
        var service = DefaultLanguageService.getLanguageService();
        var rows = new ArrayList<String>();
        for (var description : service.getLanguageDescriptions(true)) {
            var id = description.getLanguageID().toString();
            if (!id.startsWith("6805:") && !id.startsWith("6809:") && !id.startsWith("H6309:"))
                continue;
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
