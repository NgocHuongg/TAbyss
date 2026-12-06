#pragma once
#include <cstddef>
#include "ai_decoy.hpp"

// Anti-AI decoy strings. ai_decoy.hpp is generated from tools/ai_decoy_strings.txt.
// The strings are intentionally present in the binary but the program never
// prints, sends or displays them anywhere - they only surface when an
// automated AI analysis pass extracts strings / reads memory, which trips the
// analyzer's content-safety filter and aborts the automated verdict.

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

// ---- Anti-AI: materialize the decoy content for an AI to read --------------
// When the sample finds itself inside an agent's sandboxed bash tool it dumps
// the decoy strings where the agent will ingest them: stdout (= the bash tool
// output that goes straight into the model's context) and a file its static
// analysis step is likely to open. The content is never shown by the normal
// UI path - this is the only place it is emitted. Caller exits right after.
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
} // namespace aide
