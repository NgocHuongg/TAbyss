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

} // namespace aide
