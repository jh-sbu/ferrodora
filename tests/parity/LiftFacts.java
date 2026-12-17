// Decode each 16-byte slot independently in the selected language’s default context.
// @category Ferrodora
import ghidra.app.script.GhidraScript;
import ghidra.app.util.PseudoDisassembler;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.program.model.pcode.Varnode;
import java.io.PrintWriter;

public class LiftFacts extends GhidraScript {
    private String operand(Varnode v) {
        if (v == null) return "-";
        return String.format("%s:%x:%d", v.getAddress().getAddressSpace().getName(), v.getOffset(), v.getSize());
    }

    public void run() throws Exception {
        var dis = new PseudoDisassembler(currentProgram);
        long base = getScriptArgs().length > 1 ? Long.decode(getScriptArgs()[1]) : 0x401000L;
        var ram = currentProgram.getAddressFactory().getDefaultAddressSpace();
        // Some processors also define blocks in other spaces, e.g. RISC-V CSRs.
        var image = currentProgram.getMemory().getBlock(ram.getAddress(base));
        if (image == null || image.getSize() % 16 != 0) {
            throw new Exception("Expected a whole number of 16-byte slots at " + Long.toHexString(base));
        }
        try (var out = new PrintWriter(getScriptArgs()[0], "UTF-8")) {
            for (long pc = image.getStart().getOffset();
                    pc <= image.getEnd().getOffset(); pc += 16) {
                var ins = dis.disassemble(ram.getAddress(pc));
                if (ins == null) {
                    out.printf("invalid:%x%n", pc);
                    continue;
                }
                out.printf("len:%x=%d%nins:%x=%s%n", pc, ins.getLength(), pc, ins);
                int index = 0;
                for (var op : ins.getPcode()) {
                    out.printf("op:%x:%d=%s %s", pc, index++, operand(op.getOutput()), op.getMnemonic());
                    for (int i = 0; i < op.getNumInputs(); i++) {
                        var input = op.getInput(i);
                        if (i == 0 && (op.getOpcode() == PcodeOp.LOAD || op.getOpcode() == PcodeOp.STORE)) {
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
            }
            out.println("END");
        }
    }
}
