// Enumerate the installed DATA compiler specs and verify that DATA has no decompilable instructions.
// @category Ferrodora
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.script.GhidraScript;
import ghidra.program.database.ProgramDB;
import ghidra.program.disassemble.Disassembler;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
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

public class DataInventory extends GhidraScript {
    private void probe(ProgramDB program, Address base) throws Exception {
        var compilerId = program.getCompilerSpec().getCompilerSpecID().toString();
        var models = program.getCompilerSpec().getCallingConventions();
        int tx = program.startTransaction("Probe DATA");
        try {
            var memory = program.getMemory();
            memory.createInitializedBlock("data", base, models.length, (byte) 0, monitor, false)
                .setExecute(true);
            var dis = Disassembler.getDisassembler(program, monitor, null);
            for (int i = 0; i < models.length; i++) {
                var entry = base.add(i);
                var name = models[i].getName();
                var body = dis.disassemble(entry, null);
                if (!body.isEmpty())
                    throw new Exception("Unexpected disassembly in DATA for " + name + ": " + body);
                var function = program.getFunctionManager().createFunction(
                    "probe_" + i, entry, new AddressSet(entry, entry), SourceType.USER_DEFINED);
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
                var function = program.getFunctionManager().getFunctionAt(base.add(i));
                var result = decompiler.decompileFunction(function, 30, monitor);
                var name = models[i].getName();
                if ("__thiscall".equals(name) && !"pointer64".equals(compilerId)) {
                    // data-ptr32.cspec and data-ptr16.cspec cap r0 input at 4 bytes with no stack
                    // fallback, while the default ram space is 64-bit (8-byte `this` pointer).
                    var err = result.getErrorMessage();
                    if (result.decompileCompleted() || err == null ||
                        !err.contains("Cannot assign parameter address"))
                        throw new Exception("Expected __thiscall parameter assignment failure for " +
                            compilerId + ", got: " + err);
                    continue;
                }
                if (!result.decompileCompleted() || result.getDecompiledFunction() == null)
                    throw new Exception(name + ": " + result.getErrorMessage());
                var c = result.getDecompiledFunction().getC();
                if (!c.contains("halt_baddata()"))
                    throw new Exception("Expected halt_baddata() for data-only language " + name +
                        ", got: " + c);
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

            var base = ram.getAddress(0x1000L);
            probe(program, base);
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
            var id = description.getLanguageID().toString();
            if (!id.startsWith("DATA:")) continue;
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
