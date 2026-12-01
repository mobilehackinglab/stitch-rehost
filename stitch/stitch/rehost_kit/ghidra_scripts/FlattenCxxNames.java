// C++ libraries: give every function a unique, plain C identifier in the global namespace, so the
// decompiled call sites, the per-function files and the generated tree all agree on one name.
//   android::SMKVSource::read          -> android__SMKVSource__read
//   wrap(...)::lambda::__invoke (x14)  -> __invoke_0010e63c (address-suffixed when not unique)
//   GETEXTRACTORDEF.cfi                -> GETEXTRACTORDEF_cfi
// Exported (dynamic) symbols that are already plain C identifiers keep their names.
//@category Rehost
import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.*;
import ghidra.program.model.symbol.*;
import java.util.*;

public class FlattenCxxNames extends GhidraScript {
    @Override
    public void run() throws Exception {
        FunctionManager fm = currentProgram.getFunctionManager();
        Namespace global = currentProgram.getGlobalNamespace();
        Map<String, List<Function>> byName = new HashMap<>();
        List<Function> all = new ArrayList<>();
        for (Function f : fm.getFunctions(true)) {
            if (f.isExternal() || f.isThunk()) continue;   // PLT thunks keep the import's name
            all.add(f);
            String base = cname(f);
            byName.computeIfAbsent(base, k -> new ArrayList<>()).add(f);
        }
        int n = 0;
        // clang CFI jump-table slots are thunks of internal functions: give them the target's
        // name (taking a lambda's address yields the slot, the call lands in the body)
        Map<Function, Function> internalThunks = new LinkedHashMap<>();
        for (Function f : fm.getFunctions(true)) {
            if (!f.isThunk()) continue;
            Function t = f.getThunkedFunction(true);
            if (t != null && !t.isExternal()) internalThunks.put(f, t);
        }
        for (Function f : all) {
            String base = cname(f);
            String want = byName.get(base).size() > 1 ? base + "_" + f.getEntryPoint().toString() : base;
            if (want.equals(f.getName()) && f.getParentNamespace().isGlobal()) continue;
            f.setParentNamespace(global);
            f.setName(want, SourceType.USER_DEFINED);
            n++;
        }
        for (Map.Entry<Function, Function> e : internalThunks.entrySet()) {
            Function f = e.getKey();
            f.setParentNamespace(global);
            f.setName(e.getValue().getName(), SourceType.USER_DEFINED);
            n++;
        }
        println("FLATTEN DONE: " + n + " functions renamed (" + internalThunks.size() + " CFI/internal thunks)");
    }

    static String cname(Function f) {
        StringBuilder q = new StringBuilder();
        for (Namespace ns = f.getParentNamespace(); ns != null && !ns.isGlobal(); ns = ns.getParentNamespace()) {
            if (ns instanceof ghidra.program.model.listing.Library) break;
            q.insert(0, ns.getName() + "::");
        }
        // clang CFI: the body is "name.cfi", "name" is the jump-table slot; callers use "name"
        String s = (q + f.getName().replaceAll("\\.cfi$", "")).replaceAll("\\[abi:[^\\]]*\\]", "").replaceAll("<.*>", "")
                .replaceAll("~", "dtor_").replaceAll("[^A-Za-z0-9_]+", "_").replaceAll("_+$", "");
        if (s.isEmpty() || Character.isDigit(s.charAt(0))) s = "f_" + s;
        return s;
    }
}
