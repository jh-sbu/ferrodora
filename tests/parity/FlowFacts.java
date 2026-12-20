// Compare x86-64 instructions and data flow after automatic analysis.
// @category Ferrodora
import ghidra.app.script.GhidraScript;
import ghidra.app.decompiler.DecompInterface;
import ghidra.program.model.address.Address;
import ghidra.program.model.block.BasicBlockModel;
import ghidra.program.model.listing.Function;
import ghidra.program.model.pcode.PcodeOp;
import java.io.PrintWriter;

public class FlowFacts extends GhidraScript {
    private String operand(ghidra.program.model.pcode.Varnode v) {
        if (v == null) return "-";
        return String.format("%s:%x:%d", v.getAddress().getAddressSpace().getName(), v.getOffset(), v.getSize());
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

    public void run() throws Exception {
        try (var out = new PrintWriter(getScriptArgs()[0], "UTF-8")) {
            var function = getFunctionAt(toAddr(0x401000));
            var body = function.getBody();
            out.printf("entry=%x%n", function.getEntryPoint().getOffset());
            for (var range : body)
                out.printf("range:%x=%x%n", range.getMinAddress().getOffset(), range.getMaxAddress().getOffset());
            for (var ins : currentProgram.getListing().getInstructions(body, true)) {
                long pc = ins.getAddress().getOffset();
                out.printf("ins:%x=%s%n", pc, ins);
                int index = 0;
                for (var op : ins.getPcode()) {
                    out.printf("op:%x:%d=%s %s", pc, index++, operand(op.getOutput()), op.getMnemonic());
                    for (int i = 0; i < op.getNumInputs(); i++) {
                        var input = op.getInput(i);
                        if (i == 0 && (op.getOpcode() == PcodeOp.LOAD || op.getOpcode() == PcodeOp.STORE)) {
                            if (input.getOffset() != currentProgram.getAddressFactory().getDefaultAddressSpace().getSpaceID())
                                throw new Exception("Expected a memory access in default RAM");
                            out.printf(" const:0:%d", input.getSize());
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
            var model = new BasicBlockModel(currentProgram);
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
            // These ELF entry points are ordinary test functions. Use the
            // language's default ABI so the decompiler can recover parameters.
            if ("processEntry".equals(function.getCallingConventionName()))
                function.setCallingConvention(Function.DEFAULT_CALLING_CONVENTION_STRING);
            var decompiler = new DecompInterface();
            try {
                decompiler.toggleJumpLoads(true);
                if (!decompiler.openProgram(currentProgram))
                    throw new Exception(decompiler.getLastMessage());
                for (var f : currentProgram.getFunctionManager().getFunctions(true)) {
                    var result = decompiler.decompileFunction(f, 30, monitor);
                    if (!result.decompileCompleted() || result.getDecompiledFunction() == null)
                        throw new Exception("Decompilation failed for " + f + ": " + result.getErrorMessage());
                    String code = result.getDecompiledFunction().getC();
                    out.printf("c:%x=%s%n", f.getEntryPoint().getOffset(), code.trim().replaceAll("\\s+", " "));
                    if (!f.getEntryPoint().equals(function.getEntryPoint())) continue;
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
