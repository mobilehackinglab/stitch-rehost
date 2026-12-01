// For the functions listed in <closure.txt>: every global they reference (name, address,
// Ghidra data type, length), plus a raw dump of each initialized memory block.
//   args: <out_dir> <closure.txt>
//@category Quram
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.*;
import ghidra.program.model.listing.*;
import ghidra.program.model.mem.*;
import ghidra.program.model.symbol.*;
import java.io.*;
import java.nio.file.*;
import java.util.*;

public class ExportGlobals extends GhidraScript {
    @Override
    public void run() throws Exception {
        String[] a = getScriptArgs();
        File out = new File(a[0]);
        new File(out, "blocks").mkdirs();
        Set<String> names = new HashSet<>(Files.readAllLines(Paths.get(a[1])));
        FunctionManager fm = currentProgram.getFunctionManager();
        ReferenceManager rm = currentProgram.getReferenceManager();
        Map<Address, String> globals = new TreeMap<>();
        for (Function f : fm.getFunctions(true)) {
            if (!names.contains(f.getName())) continue;
            for (Address src : f.getBody().getAddresses(true)) {
                for (Reference r : rm.getReferencesFrom(src)) {
                    if (!r.getReferenceType().isData()) continue;
                    Address to = r.getToAddress();
                    if (!to.isMemoryAddress() || fm.getFunctionAt(to) != null) continue;
                    Symbol s = getSymbolAt(to);
                    Data d = getDataContaining(to);
                    String type = d == null ? "-" : d.getDataType().getDisplayName();
                    int len = d == null ? 0 : d.getLength();
                    String dstart = d == null ? "-" : d.getAddress().toString();
                    globals.put(to, (s == null ? "-" : s.getName()) + "\t" + type + "\t" + len + "\t" + dstart);
                }
            }
        }
        try (PrintWriter w = new PrintWriter(new File(out, "globals.tsv"))) {
            w.println("addr\tsymbol\ttype\tlen\tdata_start");
            for (Map.Entry<Address, String> e : globals.entrySet()) w.println(e.getKey() + "\t" + e.getValue());
        }
        try (PrintWriter w = new PrintWriter(new File(out, "blocks.tsv"))) {
            w.println("name\tstart\tsize\tinit\twrite\texec");
            for (MemoryBlock b : currentProgram.getMemory().getBlocks()) {
                if (!b.getStart().isMemoryAddress()) continue;
                w.println(b.getName() + "\t" + b.getStart() + "\t" + b.getSize() + "\t" + b.isInitialized() + "\t" + b.isWrite() + "\t" + b.isExecute());
                if (b.isInitialized() && b.getSize() < (64L << 20)) {
                    byte[] buf = new byte[(int) b.getSize()];
                    b.getBytes(b.getStart(), buf);
                    Files.write(Paths.get(out.getPath(), "blocks", b.getStart() + ".bin"), buf);
                }
            }
        }
        println("GLOBALS DONE: " + globals.size() + " referenced globals");
    }
}
