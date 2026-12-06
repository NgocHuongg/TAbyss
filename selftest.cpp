// Self-test harness for the anti-analysis framework. Prints real measured
// results of every check and of the verdict channel. Build:
//   g++ -std=c++17 -O2 selftest.cpp -o selftest.exe -lws2_32 -liphlpapi -ladvapi32
// Usage:
//   selftest.exe                full run (includes the real 10-15 s LCG delay)
//   selftest.exe --nodelay      same, skip the delay (iteration)
//   selftest.exe --hashdemo <file>   sha256 a file and compare vs embedded table

#include "anti_env.hpp"
#include "anti_ai.hpp"

static const char* sideName(unsigned s) {
    if (s == antien::SIDE_ANALYSIS) return "ANALYSIS";
    if (s == antien::SIDE_REAL)     return "REAL";
    return "TAMPER";
}

static void hashDemo(const char* path) {
    unsigned char d[32];
    if (!antien::sha256_file(path, d)) {
        printf("[-] cannot hash %s\n", path);
        return;
    }
    printf("[+] sha256(%s) = ", path);
    for (int i = 0; i < 32; i++) printf("%02x", d[i]);
    printf("\n");
    std::vector<std::vector<unsigned char> >& table = antien::hashTable();
    printf("[*] embedded hash table: %d entries\n", (int)table.size());
    for (size_t i = 0; i < table.size(); i++) {
        if (memcmp(d, &table[i][0], 32) == 0) {
            printf("[+] HIT - file matches embedded analysis-tool hash entry #%d\n", (int)i);
            return;
        }
    }
    printf("[*] MISS - file is not in the analysis-tool hash table\n");
}

int main(int argc, char* argv[]) {
    if (argc >= 3 && strcmp(argv[1], "--hashdemo") == 0) {
        hashDemo(argv[2]);
        return 0;
    }
    if (argc >= 2 && strcmp(argv[1], "--watch") == 0) {
        antien::ensure_ready();
        unsigned t0 = GetTickCount();
        printf("[*] toolwatch: polling every 500 ms (tool name + sha256 + debugger)\n");
        for (int n = 1; ; n++) {
            antien::WatchReport w = antien::toolwatch();
            printf("[%03d +%5.1fs] tools=%s hash=%s dbg=%s -> %s",
                   n, (GetTickCount() - t0) / 1000.0,
                   w.det_tools ? "HIT" : "-",
                   w.det_hash  ? "HIT" : "-",
                   w.det_dbg   ? "HIT" : "-",
                   w.analysis  ? "ANALYSIS (tripped)" : "clean");
            for (size_t i = 0; i < antien::g_suspicious.size(); i++)
                printf(" [%s]", antien::g_suspicious[i].second.c_str());
            for (size_t i = 0; i < antien::g_toolWindows.size(); i++)
                printf(" [win: %s]", antien::g_toolWindows[i].c_str());
            printf("\n");
            fflush(stdout);
            Sleep(500);
        }
    }

    antien::ensure_ready();
    aide::init();
    printf("[*] anti-AI decoy strings embedded : %d (never printed by the client)\n",
           (int)AIDE_DECOY_COUNT);
    printf("[*] anti-AI reference sink         : 0x%02x\n", (unsigned)aide::g_sink);

    bool noDelay = (argc >= 2 && strcmp(argv[1], "--nodelay") == 0);
    if (noDelay) {
        printf("[*] LCG delay                     : SKIPPED (--nodelay)\n");
        antien::g_lcg = 0x13579BDFu;
    } else {
        printf("[*] LCG delay running (10000-15000 ms)...\n");
        unsigned t0 = GetTickCount();
        unsigned ms = antien::lcg_delay();
        unsigned t1 = GetTickCount();
        printf("[+] LCG delay                     : slept %u ms (wall %u ms)\n", ms, t1 - t0);
    }

    unsigned t0 = GetTickCount();
    antien::Report rep = antien::evaluate();
    unsigned t1 = GetTickCount();

    printf("\n%-14s %-22s %-9s %s\n", "check", "channel value", "side", "weight");
    for (unsigned i = 0; i < antien::CHK_COUNT; i++) {
        printf("%-14s 0x%016llx %-9s %u\n",
               antien::kCheckName[i],
               (unsigned long long)rep.val[i],
               sideName(rep.side[i]),
               (rep.side[i] == antien::SIDE_ANALYSIS) ? antien::kWeight[i] : 0);
    }
    printf("[*] vm artifact detail            : hard=%u proof=%u soft=%u\n",
           antien::g_vmHard, antien::g_vmProof, antien::g_vmSoft);
    printf("[*] evaluate() wall time          : %u ms\n", t1 - t0);
    printf("[*] score                         : %u (threshold %u)\n", rep.score, antien::kThreshold);
    printf("[*] tampered channel detected     : %s\n", rep.tampered ? "YES" : "no");

    unsigned bad = antien::decodeAnswer(0, 0x0123456789ABCDEFull);
    printf("[*] garbage-value channel decode  : %s (patched returns get caught)\n", sideName(bad));

    printf("\n[+] VERDICT: %s\n", rep.analysis
           ? "ANALYSIS ENVIRONMENT -> decoy/inert path (client exits silently)"
           : "REAL ENVIRONMENT -> normal functionality runs");
    return rep.analysis ? 2 : 0;
}
