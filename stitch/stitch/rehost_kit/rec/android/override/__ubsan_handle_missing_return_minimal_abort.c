/* UBSan minimal-runtime handler compiled into the library: the original reports the kind and aborts
 * (abort message "ubsan: missing-return by 0x<caller>"). Same observable behaviour, without the caller address. */
void __ubsan_handle_missing_return_minimal_abort(void)
{
    fputs("ubsan: missing-return\n", stderr);
    abort();
}
