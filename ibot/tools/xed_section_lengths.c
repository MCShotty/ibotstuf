/* Emit one decoded length per x86-64 instruction, or zero for a failed byte. */
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <xed/xed-interface.h>

int main(int argc, char **argv) {
    if (argc == 2 && strcmp(argv[1], "--version") == 0) {
        puts(xed_get_version());
        return 0;
    }
    if (argc != 2)
        return 2;
    char *end;
    errno = 0;
    unsigned long long number = strtoull(argv[1], &end, 10);
    if (errno || end == argv[1] || *end || number > UINT32_MAX || number > SIZE_MAX - 14)
        return 2;
    size_t length = (size_t)number;
    /* The original decoder can look 14 bytes past the logical end of the section. */
    uint8_t *raw = malloc(length + 14);
    if (!raw || fread(raw, 1, length + 14, stdin) != length + 14) {
        free(raw);
        return 2;
    }
    xed_tables_init();
    xed_state_t mode;
    xed_state_init2(&mode, XED_MACHINE_MODE_LONG_64, XED_ADDRESS_WIDTH_64b);
    for (size_t offset = 0; offset < length;) {
        xed_decoded_inst_t row;
        xed_decoded_inst_zero_set_mode(&row, &mode);
        xed_error_enum_t error = xed_decode(&row, raw + offset, 15);
        unsigned size = error == XED_ERROR_NONE ? xed_decoded_inst_get_length(&row) : 0;
        putchar((int)size);
        offset += size ? size : 1;
    }
    free(raw);
    return fflush(stdout) || ferror(stdout);
}
