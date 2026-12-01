/* UBSan minimal-runtime handler compiled into the library: the original reports the kind and aborts
 * (abort message "ubsan: cfi-check-fail by 0x<caller>"). Same observable behaviour, without the caller address. */
void __ubsan_handle_cfi_check_fail_minimal_abort(void)
{
    fputs("ubsan: cfi-check-fail\n", stderr);
    abort();
}
