/* UBSan minimal-runtime handler compiled into the library: the original reports the kind and aborts
 * (abort message "ubsan: shift-out-of-bounds by 0x<caller>"). Same observable behaviour, without the caller address. */
void __ubsan_handle_shift_out_of_bounds_minimal_abort(void)
{
    fputs("ubsan: shift-out-of-bounds\n", stderr);
    abort();
}
