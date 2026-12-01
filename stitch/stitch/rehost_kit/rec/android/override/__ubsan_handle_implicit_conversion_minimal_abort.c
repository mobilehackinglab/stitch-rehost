/* UBSan minimal-runtime handler compiled into the library: the original reports the kind and aborts
 * (abort message "ubsan: implicit-conversion by 0x<caller>"). Same observable behaviour, without the caller address. */
void __ubsan_handle_implicit_conversion_minimal_abort(void)
{
    fputs("ubsan: implicit-conversion\n", stderr);
    abort();
}
