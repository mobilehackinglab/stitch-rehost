/* UBSan minimal-runtime handler compiled into the library: the original reports the kind and aborts
 * (abort message "ubsan: vla-bound-not-positive by 0x<caller>"). Same observable behaviour, without the caller address. */
void __ubsan_handle_vla_bound_not_positive_minimal_abort(void)
{
    fputs("ubsan: vla-bound-not-positive\n", stderr);
    abort();
}
