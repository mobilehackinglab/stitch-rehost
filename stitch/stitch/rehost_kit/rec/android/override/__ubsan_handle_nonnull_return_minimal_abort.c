/* UBSan minimal-runtime handler compiled into the library: the original reports the kind and aborts
 * (abort message "ubsan: nonnull-return by 0x<caller>"). Same observable behaviour, without the caller address. */
void __ubsan_handle_nonnull_return_minimal_abort(void)
{
    fputs("ubsan: nonnull-return\n", stderr);
    abort();
}
