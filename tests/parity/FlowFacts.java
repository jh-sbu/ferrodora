// Compare instructions and data flow after automatic analysis.
// @category Ferrodora
import ghidra.app.script.GhidraScript;
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileOptions;
import ghidra.program.model.address.Address;
import ghidra.program.model.block.BasicBlockModel;
import ghidra.program.model.data.DataType;
import ghidra.program.model.data.UnsignedIntegerDataType;
import ghidra.program.model.listing.VariableStorage;
import ghidra.program.model.pcode.FunctionPrototype;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.program.model.pcode.Varnode;
import java.io.PrintWriter;

public class FlowFacts extends GhidraScript {
    private String operand(Varnode v) {
        if (v == null) return "-";
        return String.format("%s:%x:%d", v.getAddress().getAddressSpace().getName(), v.getOffset(), v.getSize());
    }

    private String storage(VariableStorage storage) {
        if (storage.isVoidStorage()) return "void";
        var parts = new java.util.StringJoiner(",");
        for (var v : storage.getVarnodes()) parts.add(operand(v));
        if (parts.length() == 0) throw new IllegalStateException("Unassigned ABI storage");
        return parts.toString();
    }

    private void writeAbi(PrintWriter out, long entry, FunctionPrototype proto) {
        var spec = currentProgram.getCompilerSpec();
        out.printf("abi:%x:convention=%s/%s/%s%n", entry, currentProgram.getLanguageID(),
            spec.getCompilerSpecID(), proto.getModelName());
        out.printf("abi:%x:extrapop=%d%n", entry, proto.getExtraPop());
        var abi = spec.getCallingConvention(proto.getModelName());
        var sp = spec.getStackPointer();
        out.printf("abi:%x:sp=%s%n", entry, operand(new Varnode(sp.getAddress(), sp.getNumBytes())));
        for (var address : abi.getReturnAddress())
            out.printf("abi:%x:return_address=%s%n", entry, operand(address));
        // TI's models specify the PC pop with stackshift, without a
        // returnaddress element. RET and RETA read it at entry SP.
        if (currentProgram.getLanguageID().toString().startsWith("TI_MSP430")
                && abi.getReturnAddress().length == 0 && abi.getStackshift() > 0)
            out.printf("abi:%x:return_address=stack:0:%d%n", entry, abi.getStackshift());
        // The Win64 unaffected list also includes a RAM range at address zero,
        // and hexagon.cspec lists FP twice.
        var seenUnaffected = new java.util.HashSet<Long>();
        for (var reg : abi.getUnaffectedList())
            if (reg.isRegister() && !reg.getAddress().equals(sp.getAddress())
                    && seenUnaffected.add(reg.getOffset()))
                out.printf("abi:%x:preserved:%x=%s%n", entry, reg.getOffset(), operand(reg));
        out.printf("abi:%x:return=%s%n", entry, storage(proto.getReturnStorage()));
        for (int i = 0; i < proto.getNumParams(); i++)
            out.printf("abi:%x:param:%d=%s%n", entry, i, storage(proto.getParam(i).getStorage()));
        // The diamond's identical arms let Ghidra drop the unused
        // input. Query the model separately without changing the C.
        if (getScriptArgs()[2].equals("diamond") && proto.getNumParams() == 0) {
            var types = new DataType[] {proto.getReturnType(), UnsignedIntegerDataType.dataType};
            var slots = abi.getStorageLocations(currentProgram, types, false, false);
            out.printf("abi:%x:unused_param:0=%s%n", entry, storage(slots[1]));
        }
    }

    // Follow the dispatch's unique predecessor chain. The guard's other
    // successor must be the default reported by the decompiler.
    private boolean hasDefaultEdge(BasicBlockModel model, Address site, Address target) throws Exception {
        var block = model.getFirstCodeBlockContaining(site, monitor);
        var seen = new java.util.HashSet<Address>();
        while (block != null && seen.add(block.getMinAddress())) {
            var sources = block.getSources(monitor);
            if (!sources.hasNext()) break;
            var incoming = sources.next();
            if (sources.hasNext() || incoming.getFlowType().isCall()) break;
            block = incoming.getSourceBlock();
            if (block == null || !block.getFlowType().isConditional()) continue;
            var edges = block.getDestinations(monitor);
            while (edges.hasNext()) {
                var edge = edges.next();
                if (!edge.getFlowType().isCall() && edge.getDestinationAddress().equals(target)
                    && !target.equals(incoming.getDestinationAddress())) return true;
            }
        }
        return false;
    }

    private void writeFlow(PrintWriter out, BasicBlockModel model, boolean matrix,
            java.util.Collection<Address> roots) throws Exception {
        for (var root : roots) {
            var function = getFunctionAt(root);
            var body = function.getBody();
            long entry = function.getEntryPoint().getOffset();
            if (matrix) out.printf("entry:%x=%x%n", entry, entry);
            else out.printf("entry=%x%n", entry);
            for (var range : body)
                out.printf("range:%x=%x%n", range.getMinAddress().getOffset(), range.getMaxAddress().getOffset());
            for (var ins : currentProgram.getListing().getInstructions(body, true)) {
                // Delay-slot p-code and byte range are already folded into the transfer instruction.
                if (ins.isInDelaySlot()) continue;
                long pc = ins.getAddress().getOffset();
                out.printf("ins:%x=%s%n", pc, ins);
                int index = 0;
                for (var op : ins.getPcode()) {
                    out.printf("op:%x:%d=%s %s", pc, index++, operand(op.getOutput()), op.getMnemonic());
                    for (int i = 0; i < op.getNumInputs(); i++) {
                        var input = op.getInput(i);
                        if (i == 0 && (op.getOpcode() == PcodeOp.LOAD || op.getOpcode() == PcodeOp.STORE)) {
                            var ram = currentProgram.getAddressFactory().getDefaultAddressSpace();
                            var space = currentProgram.getAddressFactory().getAddressSpace((int)input.getOffset());
                            int id = space.equals(ram) ? 0 : switch (space.getName()) {
                                case "register" -> 1;
                                case "const" -> 2;
                                case "unique" -> 3;
                                case "csreg" -> 4;
                                case "mem" -> 6;
                                case "codebyte" -> 7;
                                case "ram", "RAM", "DATA", "data" -> 8;
                                case "HWSTACK" -> 9;
                                case "INTMEM" -> 10;
                                case "EXTMEM" -> 11;
                                case "PORT" -> 12;
                                case "SFR" -> 13;
                                case "ESFR" -> 14;
                                case "BITS" -> 15;
                                case "EBITS" -> 16;
                                case "IFLASH" -> 17;
                                case "XRAM" -> 18;
                                case "io" -> 19;
                                case "packet" -> 20;
                                case "constantPool" -> 21;
                                case "localVariableArray" -> 22;
                                case "parameterSpace" -> 23;
                                case "iocsr" -> 24;
                                case "BANK0" -> 25;
                                case "BANK1" -> 26;
                                case "syscall" -> 27;
                                case "sysreg" -> 28;
                                default -> throw new Exception("Unknown memory space " + space);
                            };
                            out.printf(" const:%x:%d", id, input.getSize());
                        } else out.print(" " + operand(input));
                    }
                    out.println();
                }
                for (var ref : ins.getReferencesFrom()) {
                    if (ref.getReferenceType().isJump() && !ins.getFlowType().isComputed())
                        out.printf("jump:%x=%x%n", pc, ref.getToAddress().getOffset());
                    else if (ref.getReferenceType().isCall())
                        out.printf("call:%x=%x%n", pc, ref.getToAddress().getOffset());
                }
            }
            var blocks = model.getCodeBlocksContaining(body, monitor);
            while (blocks.hasNext()) {
                var block = blocks.next();
                long start = block.getMinAddress().getOffset();
                out.printf("block:%x=%x%n", start, block.getMaxAddress().getOffset());
                var edges = block.getDestinations(monitor);
                var targets = new java.util.TreeSet<Long>();
                while (edges.hasNext()) {
                    var edge = edges.next();
                    // Calls are keyed by instruction above, outside the local CFG.
                    if (edge.getFlowType().isCall()) continue;
                    if (block.getFlowType().isComputed()) {
                        targets.add(edge.getDestinationAddress().getOffset());
                        continue;
                    }
                    String suffix = "";
                    if (block.getFlowType().isConditional())
                        suffix = edge.getFlowType().isFallthrough() ? ":fallthrough" : ":taken";
                    out.printf("edge:%x%s=%x%n", start, suffix, edge.getDestinationAddress().getOffset());
                }
                if (!targets.isEmpty()) {
                    var list = new java.util.StringJoiner(",");
                    for (long target : targets) list.add(Long.toHexString(target));
                    out.printf("edge:%x:switch=%s%n", start, list);
                }
            }
        }
    }

    public void run() throws Exception {
        try (var out = new PrintWriter(getScriptArgs()[0], "UTF-8")) {
            boolean created = false;
            var entryAddr = toAddr(getScriptArgs().length > 3 ? Long.decode(getScriptArgs()[3]) : 0x401000L);
            if (getFunctionAt(entryAddr) == null) {
                disassemble(entryAddr);
                createFunction(entryAddr, null);
                created = true;
            }
            var function = getFunctionAt(entryAddr);
            // Multiple addresses pin a subset of methods in a mixed fixture.
            var methods = new java.util.HashSet<Long>();
            if (getScriptArgs().length > 4)
                for (int i = 3; i < getScriptArgs().length; i++) {
                    long m = Long.decode(getScriptArgs()[i]);
                    methods.add(m);
                    var mAddr = toAddr(m);
                    if (getFunctionAt(mAddr) == null) {
                        disassemble(mAddr);
                        createFunction(mAddr, null);
                        created = true;
                    }
                }
            if (created || getScriptArgs()[2].endsWith("-stripped")) analyzeAll(currentProgram);
            var model = new BasicBlockModel(currentProgram);
            // Compiler fixtures contain disjoint leaf functions. Export the
            // full flow of every pinned entry, including on stripped imports.
            boolean matrix = getScriptArgs()[2].startsWith("matrix-");
            var roots = new java.util.TreeSet<Address>();
            roots.add(entryAddr);
            if (matrix) for (long m : methods) roots.add(toAddr(m));
            writeFlow(out, model, matrix, roots);
            String convention = getScriptArgs()[1];
            // Inference cases keep the results of automatic analysis intact.
            if (!convention.equals("infer")) {
                for (var f : currentProgram.getFunctionManager().getFunctions(true))
                    if (methods.isEmpty() || methods.contains(f.getEntryPoint().getOffset()))
                        f.setCallingConvention(convention);
            }
            var decompiler = new DecompInterface();
            try {
                // The PE loader annotates exported entries with their RVAs and ordinals.
                var options = new DecompileOptions();
                options.grabFromProgram(currentProgram);
                options.setPRECommentIncluded(false);
                decompiler.setOptions(options);
                decompiler.toggleJumpLoads(true);
                if (!decompiler.openProgram(currentProgram))
                    throw new Exception(decompiler.getLastMessage());
                for (var f : currentProgram.getFunctionManager().getFunctions(true)) {
                    if (!methods.isEmpty() && !methods.contains(f.getEntryPoint().getOffset())) continue;
                    var result = decompiler.decompileFunction(f, 30, monitor);
                    if (!result.decompileCompleted() || result.getDecompiledFunction() == null)
                        throw new Exception("Decompilation failed for " + f + ": " + result.getErrorMessage());
                    writeAbi(out, f.getEntryPoint().getOffset(), result.getHighFunction().getFunctionPrototype());
                    String code = result.getDecompiledFunction().getC();
                    out.printf("c:%x=%s%n", f.getEntryPoint().getOffset(), code.trim().replaceAll("\\s+", " "));
                    if (!matrix && !f.getEntryPoint().equals(function.getEntryPoint())) continue;
                    var tables = result.getHighFunction().getJumpTables();
                    if (tables == null) continue;
                    for (var table : tables) {
                        long site = table.getSwitchAddress().getOffset();
                        var cases = table.getCases();
                        var labels = table.getLabelValues();
                        // The trailing case is the unlabeled default.
                        if (cases.length != labels.length + 1 ||
                            !hasDefaultEdge(model, table.getSwitchAddress(), cases[labels.length]))
                            throw new Exception("Expected the switch default at the guard destination");
                        for (int i = 0; i < labels.length; i++)
                            out.printf("case:%x:%d=%x%n", site, labels[i], cases[i].getOffset());
                        for (var load : table.getLoadTables())
                            out.printf("table:%x=%x:%d:%d%n",site, load.getAddress().getOffset(), load.getSize(), load.getNum());
                    }
                }
            } finally {
                decompiler.dispose();
            }
            out.println("END");
        }
    }
}
