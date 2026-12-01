/* UBSan minimal-runtime handler compiled into the library: the original reports the kind and aborts
 * (abort message "ubsan: load-invalid-value by 0x<caller>"). Same observable behaviour, without the caller address. */
void __ubsan_handle_load_invalid_value_minimal_abort(void)
{
    fputs("ubsan: load-invalid-value\n", stderr);
    abort();
}
