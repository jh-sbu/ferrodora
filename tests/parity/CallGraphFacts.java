// Export functions and call references after Ghidra's automatic analysis.
// @category Ferrodora
import ghidra.app.script.GhidraScript;
import java.io.PrintWriter;
import java.util.StringJoiner;

public class CallGraphFacts extends GhidraScript {
    public void run() throws Exception {
        try (var out = new PrintWriter(getScriptArgs()[0], "UTF-8")) {
            var root = getFunctionAt(toAddr(0x401000));
            out.printf("root=%x%n", root.getEntryPoint().getOffset());
            // All functions in these fixtures are reachable from the root.
            // Enumerate Ghidra's function table independently of the call edges.
            var listing = currentProgram.getListing();
            for (var function : currentProgram.getFunctionManager().getFunctions(true)) {
                long entry = function.getEntryPoint().getOffset();
                var body = function.getBody();
                var ranges = new StringJoiner(",");
                for (var range : body) {
                    ranges.add(String.format("%x-%x", range.getMinAddress().getOffset(),
                        range.getMaxAddress().getOffset()));
                }
                out.printf("function:%x=%s%n", entry, ranges);
                for (var ins : listing.getInstructions(body, true)) {
                    for (var ref : ins.getReferencesFrom()) {
                        if (ref.getReferenceType().isCall()) {
                            out.printf("call:%x:%x=%x%n", entry, ins.getAddress().getOffset(),
                                ref.getToAddress().getOffset());
                        }
                    }
                }
            }
            out.println("END");
        }
    }
}
