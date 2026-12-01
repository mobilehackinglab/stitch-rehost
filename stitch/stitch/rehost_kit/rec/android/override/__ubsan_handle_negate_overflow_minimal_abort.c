/* UBSan minimal-runtime handler compiled into the library: the original reports the kind and aborts
 * (abort message "ubsan: negate-overflow by 0x<caller>"). Same observable behaviour, without the caller address. */
void __ubsan_handle_negate_overflow_minimal_abort(void)
{
    fputs("ubsan: negate-overflow\n", stderr);
    abort();
}
