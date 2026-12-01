/* UBSan minimal-runtime handler compiled into the library: the original reports the kind and aborts
 * (abort message "ubsan: alignment-assumption by 0x<caller>"). Same observable behaviour, without the caller address. */
void __ubsan_handle_alignment_assumption_minimal_abort(void)
{
    fputs("ubsan: alignment-assumption\n", stderr);
    abort();
}
