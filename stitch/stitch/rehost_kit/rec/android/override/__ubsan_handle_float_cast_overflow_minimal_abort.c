/* UBSan minimal-runtime handler compiled into the library: the original reports the kind and aborts
 * (abort message "ubsan: float-cast-overflow by 0x<caller>"). Same observable behaviour, without the caller address. */
void __ubsan_handle_float_cast_overflow_minimal_abort(void)
{
    fputs("ubsan: float-cast-overflow\n", stderr);
    abort();
}
