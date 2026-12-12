// Export the shared facts selected by the parity runner.
// @category Ferrodora
import ghidra.app.script.GhidraScript;
import ghidra.program.model.symbol.Symbol;
import java.io.PrintWriter;
import java.util.List;

public class ExportFacts extends GhidraScript {
    public void run() throws Exception {
        String[] args = getScriptArgs();
        try (PrintWriter out = new PrintWriter(args[1], "UTF-8")) {
            if (args[0].equals("raw")) {
                bytes(out, 0x1000, 6);
            } else if (args[0].equals("elf")) {
                bytes(out, 0x400000, 2);
                bytes(out, 0x401000, 4);
                for (String name : new String[] {"_start", "payload"}) {
                    List<Symbol> symbols = currentProgram.getSymbolTable().getGlobalSymbols(name);
                    if (symbols.size() != 1) throw new Exception("Expected one global symbol " + name);
                    out.printf("symbol:%s=%x%n", name, symbols.get(0).getAddress().getOffset());
                }
            } else if (args[0].equals("avr")) {
                for (String name : new String[] {".text", ".text.second", ".data", ".bss"}) {
                    var block = currentProgram.getMemory().getBlock(name);
                    if (block == null) throw new Exception("Missing block " + name);
                    var address = block.getStart();
                    out.printf("block:%s=%s:%x%n", name, address.getAddressSpace().getName(), address.getOffset());
                    out.printf("size:%s=%x%n", name, block.getSize());
                    if (name.equals(".bss")) continue;
                    out.printf("content:%s=", name);
                    for (int i = 0; i < 2; i++) out.printf("%02x", currentProgram.getMemory().getByte(address.add(i)) & 0xff);
                    out.println();
                }
            } else if (args[0].equals("pe")) {
                bytes(out, 0x401000, 4);
            } else if (args[0].equals("macho")) {
                bytes(out, 0x2000, 4);
            } else throw new Exception("Unknown fixture " + args[0]);
            if (out.checkError()) throw new Exception("Failed writing facts");
        }
    }
    private void bytes(PrintWriter out, long address, int length) throws Exception {
        out.printf("bytes:%x:%d=", address, length);
        for (int i = 0; i < length; i++)
            out.printf("%02x", currentProgram.getMemory().getByte(toAddr(address + i)) & 0xff);
        out.println();
    }
}
