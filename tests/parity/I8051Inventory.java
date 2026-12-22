// Enumerate the installed 8051 compiler specs and smoke-test each selectable convention.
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
import java.util.Set;
import java.util.StringJoiner;

public class I8051Inventory extends GhidraScript {
    // Intel 8051 / 80251 / 80390 / MX51 / CIP-51 `RET` (0x22).
    private static final byte[] RET = new byte[] {0x22};

    // Compiler specs whose default prototype cannot accept the implicit `this` pointer
    // under Ghidra's synthesized `__thiscall` alias (ParamUnassignedError).
    private static final Set<String> EXCLUDED_THISCALL_SPECS = Set.of(
        "8051_archimedes.cspec",
        "80251.cspec",
        "80390.cspec",
        "mx51.cspec"
    );

    private static long baseOffset(String languageId) {
        if ("8051:BE:24:mx51".equals(languageId)) return 0x800100L;
        if ("80251:BE:24:default".equals(languageId)) return 0xff0100L;
        return 0x100L;
    }

    private void probe(ProgramDB program, Address base, String cspecName) throws Exception {
        // Give each convention a distinct entry so no cached function can satisfy another probe.
        var models = program.getCompilerSpec().getCallingConventions();
        int tx = program.startTransaction("Create return stubs");
        try {
            var memory = program.getMemory();
            var bytes = new byte[models.length * RET.length];
            for (int i = 0; i < models.length; i++)
                System.arraycopy(RET, 0, bytes, i * RET.length, RET.length);
            memory.createInitializedBlock("code", base, bytes.length, (byte) 0, monitor, false)
                .setExecute(true);
            memory.setBytes(base, bytes);
            var dis = Disassembler.getDisassembler(program, monitor, null);
            for (int i = 0; i < models.length; i++) {
                var entry = base.add(i * (long) RET.length);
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
                var function = program.getFunctionManager().getFunctionAt(base.add(i * (long) RET.length));
                var result = decompiler.decompileFunction(function, 30, monitor);
                var name = models[i].getName();
                if ("__thiscall".equals(name) && EXCLUDED_THISCALL_SPECS.contains(cspecName)) {
                    var err = result.getErrorMessage();
                    if (result.decompileCompleted() || err == null ||
                        !err.contains("Cannot assign parameter address"))
                        throw new Exception("Expected __thiscall parameter assignment failure for " +
                            cspecName + ", got: " + err);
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
            var base = ram.getAddress(baseOffset(langId));
            probe(program, base, cspecName);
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
            if (!id.startsWith("8051:") && !id.startsWith("80251:") && !id.startsWith("80390:"))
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
