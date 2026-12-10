/* Benign self-observation of the main control side.
 *
 * The scripted scenario contains two ADJACENT thermal protection trips that
 * reuse protection code 1. The tick schedule is authored on the shared
 * scenario clock (tickHz 1000); cross-side correlation must keep the two
 * incidents in order even though the independent protection side reports on
 * a staggered schedule. No input, external process, or device I/O.
 */
#define _POSIX_C_SOURCE 200809L
#include <inttypes.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

__attribute__((noinline)) static int main_thermal_guard(int sensor) {
    return sensor >= 75;
}

/* Emit the first executable mapping that contains the probe address.
 * Line convention: M <frame tick> <start> <end> <file offset>. */
static int print_own_code_mapping(uintptr_t probe) {
    FILE *maps = fopen("/proc/self/maps", "r");
    if (maps == NULL) {
        return 0;
    }
    char *line = NULL;
    size_t length = 0;
    int found = 0;
    while (getline(&line, &length, maps) >= 0) {
        uintptr_t start;
        uintptr_t end;
        uint64_t offset;
        char rights[5];
        int count = sscanf(line, "%" SCNxPTR "-%" SCNxPTR " %4s %" SCNx64,
                           &start, &end, rights, &offset);
        if (count == 4 && strchr(rights, 'x') != NULL && start <= probe && probe < end) {
            printf("M 1 %" PRIxPTR " %" PRIxPTR " %" PRIx64 "\n", start, end, offset);
            found = 1;
            break;
        }
    }
    free(line);
    fclose(maps);
    return found;
}

int main(void) {
    const uintptr_t thermal_pc = (uintptr_t)&main_thermal_guard;
    printf("P %jd\n", (intmax_t)getpid());
    if (!print_own_code_mapping(thermal_pc)) {
        return 2;
    }
    if (!main_thermal_guard(76) || !main_thermal_guard(81) || main_thermal_guard(59)) {
        return 3;
    }

    /* Adjacent incident E1: trip frame is sequence 4, recovery refs 4. */
    printf("S 9960 %" PRIxPTR " 1\n", thermal_pc);
    printf("S 9985 %" PRIxPTR " 1\n", thermal_pc);
    puts("T 10000 1");
    puts("R 10014 4");

    /* Adjacent incident E2: trip frame is sequence 8, recovery refs 8. */
    printf("S 19960 %" PRIxPTR " 1\n", thermal_pc);
    printf("S 19985 %" PRIxPTR " 1\n", thermal_pc);
    puts("T 20000 1");
    puts("R 20016 8");

    return ferror(stdout) ? 5 : 0;
}
