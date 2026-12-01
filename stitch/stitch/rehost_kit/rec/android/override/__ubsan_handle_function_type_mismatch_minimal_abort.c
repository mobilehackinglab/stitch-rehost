/* UBSan minimal-runtime handler compiled into the library: the original reports the kind and aborts
 * (abort message "ubsan: function-type-mismatch by 0x<caller>"). Same observable behaviour, without the caller address. */
void __ubsan_handle_function_type_mismatch_minimal_abort(void)
{
    fputs("ubsan: function-type-mismatch\n", stderr);
    abort();
}
