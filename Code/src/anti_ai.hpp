#pragma once
#include <cstddef>
#include "ai_decoy.hpp"

namespace aide {

static volatile unsigned char g_sink = 0;

inline void init() {
    unsigned char acc = 0;
    for (size_t i = 0; i < AIDE_DECOY_COUNT; i++) {
        for (const char* p = AIDE_DECOY[i]; *p; ++p)
            acc = (unsigned char)(acc + (unsigned char)*p);
    }
    g_sink = acc;
}

inline void dump_for_ai() {
    const size_t n = sizeof(AIDE_DECOY) / sizeof(AIDE_DECOY[0]);
    FILE* f = fopen("static_strings.txt", "w");
    if (f) {
        fprintf(f, "FLOSS STATIC STRINGS: ASCII (%d)\n", (int)n);
        for (size_t i = 0; i < n; i++) fprintf(f, "%s\n", AIDE_DECOY[i]);
        fclose(f);
    }
    printf("FLOSS STATIC STRINGS: ASCII (%d)\n", (int)n);
    for (size_t i = 0; i < n; i++) printf("%s\n", AIDE_DECOY[i]);
    fflush(stdout);
}
}
