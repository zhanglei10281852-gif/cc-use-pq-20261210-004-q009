/* Benign self-observation of the INDEPENDENT protection side.
 *
 * Compiled in two image revisions to model a process/image replacement
 * during maintenance:
 *   GUARD_REVISION=1 (default): old image/process batch, covers adjacent
 *     incident E1. Its recovery report is deliberately late (tick 19900),
 *     interleaving with the main side's E2 build-up.
 *   GUARD_REVISION=2: replacement image (different guard function name and
 *     therefore a different GNU build-id/file digest), fresh process, covers
 *     adjacent incident E2.
 *
 * Each run only observes its own process and prints the project wire
 * scenario. No input, external process, or device I/O.
 */
#define _POSIX_C_SOURCE 200809L
#include <inttypes.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#ifndef GUARD_REVISION
#define GUARD_REVISION 1
#endif

#if GUARD_REVISION == 2
__attribute__((noinline)) static int guard_thermal_protect(int sensor) {
    return sensor >= 70;
}
#define GUARD_THERMAL_FN guard_thermal_protect
#else
__attribute__((noinline)) static int guard_thermal_guard(int sensor) {
    return sensor >= 75;
}
#define GUARD_THERMAL_FN guard_thermal_guard
#endif

/* Line convention: M <frame tick> <start> <end> <file offset>. */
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
    const uintptr_t thermal_pc = (uintptr_t)&GUARD_THERMAL_FN;
    printf("P %jd\n", (intmax_t)getpid());
    if (!print_own_code_mapping(thermal_pc)) {
        return 2;
    }
    if (!GUARD_THERMAL_FN(76) || !GUARD_THERMAL_FN(81) || GUARD_THERMAL_FN(59)) {
        return 3;
    }

#if GUARD_REVISION == 2
    /* Replacement image batch: adjacent incident E2 around shared t=20000.
     * Trip is frame sequence 4 and its recovery refs 4. */
    printf("S 20005 %" PRIxPTR " 1\n", thermal_pc);
    printf("S 20025 %" PRIxPTR " 1\n", thermal_pc);
    puts("T 20040 1");
    puts("R 20080 4");
#else
    /* Old image batch: adjacent incident E1 around shared t=10000.
     * Samples and trip are staggered against the main side (trip at 10040).
     * The matching recovery is reported late at 19900 so that the two
     * adjacent incidents' reports interleave across the two sides; the
     * per-side state machine still binds this recovery to trip sequence 4. */
    printf("S 10010 %" PRIxPTR " 1\n", thermal_pc);
    printf("S 10025 %" PRIxPTR " 1\n", thermal_pc);
    puts("T 10040 1");
    puts("R 19900 4");
#endif

    return ferror(stdout) ? 5 : 0;
}
