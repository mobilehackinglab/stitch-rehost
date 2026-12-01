struct qsym {
    const char *name;
    unsigned long vaddr;   /* offset of the function in the original library */
    unsigned long size;    /* from the dynamic symbol table, 0 when unknown */
    void **slot;           /* dispatcher slot used by rehosted callers */
    void *rh;              /* counting entry of the rehosted implementation, 0 when not rehosted */
    unsigned long *cnt;    /* calls into the rehosted implementation */
};
extern const struct qsym qsyms[];
