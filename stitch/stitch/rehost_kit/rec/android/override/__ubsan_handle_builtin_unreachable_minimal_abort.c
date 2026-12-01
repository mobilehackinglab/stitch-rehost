/* UBSan minimal-runtime handler compiled into the library: the original reports the kind and aborts
 * (abort message "ubsan: builtin-unreachable by 0x<caller>"). Same observable behaviour, without the caller address. */
void __ubsan_handle_builtin_unreachable_minimal_abort(void)
{
    fputs("ubsan: builtin-unreachable\n", stderr);
    abort();
}
