// Stripping removes the ARM mapping symbols. These fixtures contain only Thumb code.
// @category Ferrodora
import ghidra.app.script.GhidraScript;
import java.math.BigInteger;

public class ThumbMode extends GhidraScript {
    @Override
    public void run() throws Exception {
        var text = currentProgram.getMemory().getBlock(".text");
        var context = currentProgram.getProgramContext();
        context.setValue(context.getRegister("TMode"), text.getStart(), text.getEnd(), BigInteger.ONE);
    }
}
