/* UBSan minimal-runtime handler compiled into the library: the original reports the kind and aborts
 * (abort message "ubsan: type-mismatch by 0x<caller>"). Same observable behaviour, without the caller address. */
void __ubsan_handle_type_mismatch_minimal_abort(void)
{
    fputs("ubsan: type-mismatch\n", stderr);
    abort();
}
