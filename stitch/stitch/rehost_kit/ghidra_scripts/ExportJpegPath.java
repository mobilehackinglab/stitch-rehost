// Decompile every function reachable from the JPEG decode entry points and dump
// per-function C, the call graph, external imports and the recovered data types.
//   args: <out_dir> <entry1,entry2,...>
//@category Quram
import ghidra.app.script.GhidraScript;
import ghidra.app.decompiler.*;
import ghidra.program.model.listing.*;
import ghidra.program.model.data.*;
import ghidra.program.model.symbol.*;
import ghidra.util.task.TaskMonitor;
import java.io.*;
import java.util.*;

public class ExportJpegPath extends GhidraScript {
    @Override
    public void run() throws Exception {
        String[] a = getScriptArgs();
        File out = new File(a[0]);
        new File(out, "funcs").mkdirs();
        FunctionManager fm = currentProgram.getFunctionManager();

        Deque<Function> work = new ArrayDeque<>();
        for (String e : a[1].split(",")) {
            if (e.equals("*")) {   // whole library: every function that has a body
                for (Function f : fm.getFunctions(true)) if (!f.isExternal() && !f.isThunk()) work.add(f);
                continue;
            }
            List<Function> fs = getGlobalFunctions(e);
            if (fs.isEmpty()) { println("missing entry " + e); continue; }
            work.addAll(fs);
        }
        // breadth-first over the static call graph; externals/thunks are recorded, not followed
        Map<Function, Set<Function>> graph = new LinkedHashMap<>();
        Set<String> externals = new TreeSet<>();
        while (!work.isEmpty()) {
            Function f = work.poll();
            if (graph.containsKey(f)) continue;
            if (f.isExternal() || f.isThunk()) {
                Function t = f.isThunk() ? f.getThunkedFunction(true) : f;
                String name = t != null ? t.getName() : f.getName();
                // exported functions are called through the PLT too: follow the
                // library's own definition of that symbol when there is one
                Function local = null;
                for (Function g : getGlobalFunctions(name))
                    if (!g.isExternal() && !g.isThunk()) local = g;
                if (local != null) work.add(local); else externals.add(name);
                continue;
            }
            Set<Function> callees = new HashSet<>(f.getCalledFunctions(TaskMonitor.DUMMY));
            // function pointers taken directly, or stored in data tables the function reads
            // (the IDCT variants are dispatched through such tables, not called)
            ReferenceManager rm = currentProgram.getReferenceManager();
            for (ghidra.program.model.address.Address src : f.getBody().getAddresses(true)) {
                for (Reference r : rm.getReferencesFrom(src)) {
                    if (!r.getReferenceType().isData()) continue;
                    ghidra.program.model.address.Address to = r.getToAddress();
                    Function direct = fm.getFunctionAt(to);
                    if (direct != null) { callees.add(direct); continue; }
                    Data dat = getDataAt(to);
                    if (dat != null && dat.isPointer()) {
                        Object v = dat.getValue();
                        if (v instanceof ghidra.program.model.address.Address) {
                            Function viaPtr = fm.getFunctionAt((ghidra.program.model.address.Address) v);
                            if (viaPtr != null) callees.add(viaPtr);
                        }
                    }
                    // C++ vtables / callback structs: a run of code pointers starting at the
                    // referenced address (constructors store &vtable+0x10, not a pointer datum)
                    for (int k = 0; k < 64; k++) {
                        ghidra.program.model.address.Address slot = to.add(8L * k);
                        long v;
                        try { v = currentProgram.getMemory().getLong(slot); } catch (Exception ex) { break; }
                        Function viaTbl;
                        try { viaTbl = fm.getFunctionAt(to.getNewAddress(v)); } catch (Exception ex) { viaTbl = null; }
                        if (viaTbl == null) { if (k > 0) break; else continue; }
                        callees.add(viaTbl);
                    }
                }
            }
            graph.put(f, callees);
            work.addAll(callees);
        }

        DecompInterface d = new DecompInterface();
        DecompileOptions opt = new DecompileOptions();
        d.setOptions(opt);
        d.toggleCCode(true);
        d.toggleSyntaxTree(false);
        d.openProgram(currentProgram);

        int ok = 0, fail = 0;
        try (PrintWriter idx = new PrintWriter(new File(out, "functions.tsv"));
             PrintWriter cg = new PrintWriter(new File(out, "callgraph.tsv"))) {
            idx.println("name\tentry\tbytes\tstatus");
            for (Map.Entry<Function, Set<Function>> en : graph.entrySet()) {
                Function f = en.getKey();
                monitor.checkCancelled();
                DecompileResults r = d.decompileFunction(f, 120, monitor);
                String status;
                if (r != null && r.decompileCompleted() && r.getDecompiledFunction() != null) {
                    try (PrintWriter w = new PrintWriter(new File(out, "funcs/" + f.getName() + "@" + f.getEntryPoint() + ".c"))) {
                        w.print(r.getDecompiledFunction().getC());
                    }
                    status = "ok"; ok++;
                } else {
                    status = "FAIL:" + (r == null ? "null" : r.getErrorMessage()).replace('\n', ' '); fail++;
                }
                idx.println(f.getName() + "\t" + f.getEntryPoint() + "\t" + f.getBody().getNumAddresses() + "\t" + status);
                for (Function c : en.getValue()) cg.println(f.getName() + "\t" + c.getName());
            }
        }
        try (PrintWriter w = new PrintWriter(new File(out, "externals.txt"))) {
            for (String s : externals) w.println(s);
        }
        try (FileWriter w = new FileWriter(new File(out, "types.h"))) {
            DataTypeWriter dtw = new DataTypeWriter(currentProgram.getDataTypeManager(), w);
            List<DataType> all = new ArrayList<>();
            currentProgram.getDataTypeManager().getAllDataTypes(all);
            dtw.write(all, monitor);
        }
        println(String.format("EXPORT DONE: %d functions decompiled, %d failed, %d externals", ok, fail, externals.size()));
    }
}
