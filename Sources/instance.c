/* Signed test code for the two-instance layout prototype.
 * The state is hidden so the compiled references stay PC-relative to the
 * state page instead of going through an interposable GOT entry.  The helper
 * only reports its offset inside the loaded image; it does not touch state. */
__attribute__((visibility("hidden"))) int lfi_instance_state;

__attribute__((visibility("default"))) int lfi_instance_add(int delta) {
    lfi_instance_state += delta;
    return lfi_instance_state;
}

__attribute__((visibility("default"))) unsigned long lfi_instance_state_address(void) {
    return (unsigned long)&lfi_instance_state;
}
