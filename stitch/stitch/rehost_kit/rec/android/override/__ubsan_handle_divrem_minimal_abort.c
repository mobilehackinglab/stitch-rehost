/* UBSan minimal-runtime handler compiled into the library: the original reports the kind and aborts
 * (abort message "ubsan: divrem by 0x<caller>"). Same observable behaviour, without the caller address. */
void __ubsan_handle_divrem_minimal_abort(void)
{
    fputs("ubsan: divrem\n", stderr);
    abort();
}
