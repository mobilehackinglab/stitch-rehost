// Pre-script: give the bionic imports (and Quram's one-instruction libc wrappers) real
// prototypes before analysis. Without them Ghidra types malloc() as returning nothing
// and treats __stack_chk_fail as consuming the return value, so every caller's
// return type is lost.
//@category Quram
import ghidra.app.cmd.function.ApplyFunctionSignatureCmd;
import ghidra.app.cmd.function.FunctionRenameOption;
import ghidra.app.script.GhidraScript;
import ghidra.app.util.cparser.C.CParserUtils;
import ghidra.program.model.data.FunctionDefinitionDataType;
import ghidra.program.model.data.PointerDataType;
import ghidra.program.model.listing.Function;
import ghidra.program.model.symbol.SourceType;

public class ApplyLibcSigs extends GhidraScript {
    static final String[] SIGS = {
        "void *malloc(unsigned long n)", "void *calloc(unsigned long n, unsigned long m)",
        "void *realloc(void *p, unsigned long n)", "void free(void *p)",
        "void *memset(void *d, int c, unsigned long n)", "void *memcpy(void *d, void *s, unsigned long n)",
        "void *memmove(void *d, void *s, unsigned long n)", "int memcmp(void *a, void *b, unsigned long n)",
        "unsigned long strlen(char *s)", "char *strcpy(char *d, char *s)", "char *strstr(char *h, char *n)",
        "int usleep(unsigned int us)", "void abort(void)", "void __stack_chk_fail(void)",
        "int *__errno(void)", "void *fopen(char *p, char *m)", "int fclose(void *f)",
        "unsigned long fread(void *b, unsigned long s, unsigned long n, void *f)",
        "unsigned long fwrite(void *b, unsigned long s, unsigned long n, void *f)",
        "int fseek(void *f, long o, int w)", "long ftell(void *f)",
        "int pthread_mutex_lock(void *m)", "int pthread_mutex_unlock(void *m)",
        "int pthread_mutex_init(void *m, void *a)", "int pthread_create(void *t, void *a, void *fn, void *arg)",
        "int pthread_join(unsigned long t, void **r)",
        "int __android_log_print(int prio, char *tag, char *fmt)",
        "void *QURAMWINK_OsMalloc(unsigned long n)", "void *QURAMWINK_OsRealloc(void *p, unsigned long n)",
        "void *QURAMWINK_OsMemset(void *d, int c, unsigned long n)",
        "void *QURAMWINK_OsMemcpy(void *d, void *s, unsigned long n)", "void QURAMWINK_OsFree(void *p)",
        "int QURAMWINK_OsSleep(unsigned int us)",
        "int QURAMWINK_OsThreadMutex_Lock(void *m)", "int QURAMWINK_OsThreadMutex_Unlock(void *m)",
        "int QURAMWINK_OsThreadMutex_Init(void *m, void *a)",
        // Android NDK / bionic / libc++ imports of C++ system libraries (media extractors, codecs)
        "void *AMediaFormat_new(void)", "int AMediaFormat_delete(void *f)", "int AMediaFormat_clear(void *f)",
        "int AMediaFormat_copy(void *to, void *from)",
        "bool AMediaFormat_getInt32(void *f, char *k, int *v)", "bool AMediaFormat_getInt64(void *f, char *k, long *v)",
        "bool AMediaFormat_getString(void *f, char *k, char **v)",
        "bool AMediaFormat_getBuffer(void *f, char *k, void **d, unsigned long *n)",
        "void AMediaFormat_setInt32(void *f, char *k, int v)", "void AMediaFormat_setInt64(void *f, char *k, long v)",
        "void AMediaFormat_setString(void *f, char *k, char *v)",
        "void AMediaFormat_setBuffer(void *f, char *k, void *d, unsigned long n)",
        "int AIBinder_getCallingUid(void)", "void __android_log_assert(char *c, char *tag, char *fmt)",
        "void __cfi_slowpath(unsigned long id, void *p)",
        "void *__memcpy_chk(void *d, void *s, unsigned long n, unsigned long dn)",
        "unsigned long __strlen_chk(char *s, unsigned long n)",
        "char *__strncpy_chk2(char *d, char *s, unsigned long n, unsigned long dn, unsigned long sn)",
        "int __vsnprintf_chk(char *d, unsigned long n, int fl, unsigned long dn, char *fmt, void *ap)",
        "int vsnprintf(char *d, unsigned long n, char *fmt, void *ap)",
        "int strcmp(char *a, char *b)", "int strncmp(char *a, char *b, unsigned long n)",
        "int strcasecmp(char *a, char *b)", "int strncasecmp(char *a, char *b, unsigned long n)",
        "void *memchr(void *s, int c, unsigned long n)", "long write(int fd, void *b, unsigned long n)",
        "int clock_gettime(int c, void *ts)", "unsigned long getauxval(unsigned long t)",
        "int __system_property_get(char *k, char *v)", "void android_set_abort_message(char *m)",
        "int pthread_mutex_destroy(void *m)",
        "int __cxa_guard_acquire(void *g)", "void __cxa_guard_release(void *g)",
        "int __cxa_atexit(void *fn, void *arg, void *dso)", "void __cxa_finalize(void *dso)",
        "void __cxa_pure_virtual(void)", "void __libcpp_verbose_abort(char *fmt)",
        "char *FourCCToMime(unsigned int fourcc)", "bool GetBoolProperty(void *key, bool dflt)",
        // libc++ shared_ptr control block (std::__shared_weak_count members take `this`)
        "void __release_weak(void *self)", "void *__get_deleter(void *self, void *type_info)",
        // libandroidicu (ICU C API with an _android suffix)
        "void *ucnv_open_android(char *name, int *err)", "void ucnv_close_android(void *cnv)",
        "void ucnv_convertEx_android(void *tcnv, void *scnv, char **t, char *tlim, char **s, char *slim, void *pstart, void **psrc, void **ptgt, void *plim, char reset, char flush, int *err)",
        "void *ucsdet_open_android(int *err)", "void ucsdet_setText_android(void *d, char *text, int len, int *err)",
        "void **ucsdet_detectAll_android(void *d, int *found, int *err)", "char *ucsdet_getName_android(void *m, int *err)",
        "int ucsdet_getConfidence_android(void *m, int *err)",
        // libsextractorvc1utils (Samsung VC-1 sequence-layer helpers)
        "int dec_slm(void *meta, unsigned char *buf, int len, int w, int h)", "int enc_slm_bs(unsigned char *buf, void *meta)",
    };
    // imports whose names are not C identifiers: Ghidra name -> prototype
    static final String[][] ALIAS = {
        {"operator.new", "void *fn(unsigned long n)"}, {"operator.new[]", "void *fn(unsigned long n)"},
        {"operator.delete", "void fn(void *p)"}, {"operator.delete[]", "void fn(void *p)"},
    };
    static final java.util.Set<String> NORETURN = java.util.Set.of(
        "__stack_chk_fail", "abort", "__android_log_assert", "__libcpp_verbose_abort", "__cxa_pure_virtual");

    @Override
    public void run() throws Exception {
        int applied = 0;
        for (String sig : SIGS) {
            String name = sig.substring(0, sig.indexOf('(')).replaceAll(".*[ *]", "");
            FunctionDefinitionDataType def = CParserUtils.parseSignature((ghidra.app.services.DataTypeManagerService) null, currentProgram, sig);
            if (def == null) { println("could not parse " + sig); continue; }
            // CParserUtils drops the '*' of a pointer return when parsing without a DataTypeManagerService
            // (malloc came out as `void malloc(ulong)`, so every caller lost the allocated pointer).
            if (sig.substring(0, sig.indexOf('(')).contains("*")) def.setReturnType(new PointerDataType());
            for (Function f : getGlobalFunctions(name)) apply(f, def, name);
            for (Function f : currentProgram.getFunctionManager().getExternalFunctions())
                if (f.getName().equals(name)) apply(f, def, name);
            // C++ imports live in a class namespace (std::__shared_weak_count::__release_weak): their
            // PLT thunks are not global functions, so match thunks by simple name in any namespace
            for (Function f : currentProgram.getFunctionManager().getFunctions(true))
                if (f.isThunk() && f.getName().equals(name) && !f.getParentNamespace().isGlobal()) apply(f, def, name);
            applied++;
        }
        for (String[] al : ALIAS) {
            FunctionDefinitionDataType def = CParserUtils.parseSignature((ghidra.app.services.DataTypeManagerService) null, currentProgram, al[1]);
            if (def == null) continue;
            if (al[1].startsWith("void *")) def.setReturnType(new PointerDataType());
            for (Function f : currentProgram.getFunctionManager().getExternalFunctions())
                if (f.getName().equals(al[0])) { apply(f, def, al[0]); applied++; }
        }
        println("ApplyLibcSigs: " + applied + " prototypes");
        for (Function f : getGlobalFunctions("QURAMWINK_OsMalloc")) println("ApplyLibcSigs check: " + f.getSignature().getPrototypeString());
    }

    private void apply(Function f, FunctionDefinitionDataType def, String name) {
        // never rename: thunks carry default names, and the parsed definition's name can keep the `*`
        // of a pointer return (`*malloc`), which RENAME_IF_DEFAULT would copy onto the PLT thunk
        new ApplyFunctionSignatureCmd(f.getEntryPoint(), def, SourceType.USER_DEFINED, false,
                                      FunctionRenameOption.NO_CHANGE).applyTo(currentProgram);
        // the prototype spells `this` out as its first parameter: no implicit __thiscall `this` on top
        try {
            if ("__thiscall".equals(f.getCallingConventionName())) f.setCallingConvention(Function.DEFAULT_CALLING_CONVENTION_STRING);
        } catch (Exception e) { println("calling convention of " + name + ": " + e); }
        if (NORETURN.contains(name)) f.setNoReturn(true);
    }
}
