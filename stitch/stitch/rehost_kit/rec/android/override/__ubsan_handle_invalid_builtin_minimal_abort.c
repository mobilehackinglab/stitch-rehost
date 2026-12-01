/* UBSan minimal-runtime handler compiled into the library: the original reports the kind and aborts
 * (abort message "ubsan: invalid-builtin by 0x<caller>"). Same observable behaviour, without the caller address. */
void __ubsan_handle_invalid_builtin_minimal_abort(void)
{
    fputs("ubsan: invalid-builtin\n", stderr);
    abort();
}
