// Pre-script: turn on the decompiler-based parameter/return-type inference that
// headless analysis leaves off by default.
//@category Quram
import ghidra.app.script.GhidraScript;

public class EnableParamId extends GhidraScript {
    @Override
    public void run() throws Exception {
        setAnalysisOption(currentProgram, "Decompiler Parameter ID", "true");
        println("Decompiler Parameter ID enabled");
    }
}
