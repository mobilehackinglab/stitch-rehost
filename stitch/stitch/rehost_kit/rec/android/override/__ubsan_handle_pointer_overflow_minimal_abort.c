/* UBSan minimal-runtime handler compiled into the library: the original reports the kind and aborts
 * (abort message "ubsan: pointer-overflow by 0x<caller>"). Same observable behaviour, without the caller address. */
void __ubsan_handle_pointer_overflow_minimal_abort(void)
{
    fputs("ubsan: pointer-overflow\n", stderr);
    abort();
}
