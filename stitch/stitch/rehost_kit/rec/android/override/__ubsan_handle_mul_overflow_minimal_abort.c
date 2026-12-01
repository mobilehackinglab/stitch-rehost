/* UBSan minimal-runtime handler compiled into the library: the original reports the kind and aborts
 * (abort message "ubsan: mul-overflow by 0x<caller>"). Same observable behaviour, without the caller address. */
void __ubsan_handle_mul_overflow_minimal_abort(void)
{
    fputs("ubsan: mul-overflow\n", stderr);
    abort();
}
