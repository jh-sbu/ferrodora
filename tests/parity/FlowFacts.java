// Compare x86-64 instructions and data flow after automatic analysis.
// @category Ferrodora
import ghidra.app.script.GhidraScript;
import ghidra.app.decompiler.DecompInterface;
import ghidra.program.model.block.BasicBlockModel;
import ghidra.program.model.pcode.PcodeOp;
import java.io.PrintWriter;

public class FlowFacts extends GhidraScript {
    private String operand(ghidra.program.model.pcode.Varnode v) {
        if (v == null) return "-";
        return String.format("%s:%x:%d", v.getAddress().getAddressSpace().getName(), v.getOffset(), v.getSize());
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
            var blocks = new BasicBlockModel(currentProgram).getCodeBlocksContaining(body, monitor);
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
            var decompiler = new DecompInterface();
            try {
                decompiler.toggleJumpLoads(true);
                decompiler.openProgram(currentProgram);
                var result = decompiler.decompileFunction(function, 30, monitor);
                var tables = result.getHighFunction().getJumpTables();
                if (tables == null || tables.length == 0) {
                    String code = result.getDecompiledFunction().getC();
                    String statement = code.substring(code.indexOf('{') + 1, code.lastIndexOf('}')).trim();
                    out.println("statement=" + statement.replaceAll("\\s+", " "));
                } else {
                    for (var table : tables) {
                        long site = table.getSwitchAddress().getOffset();
                        var cases = table.getCases();
                        var labels = table.getLabelValues();
                        // The trailing, unlabeled default is the guard's taken edge.
                        if (cases.length != labels.length + 1 ||
                            !cases[labels.length].equals(getInstructionAt(toAddr(0x401003)).getFlows()[0]))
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
