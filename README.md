Educational purpose only.

# Structure
```
BUILD.bat                       one-shot build: compile + VERSIONINFO + UAC manifest + SPack pack
Code/src/                       sources (client.cpp, selftest.cpp, anti_env/anti_ai/obf/persistence/task_xml/enc_blobs/ai_decoy .hpp)
Code/tools/                     generators (gen_enc.py, gen_hashes.py) + string/hash data
Code/libs/nlohmann/             third-party JSON library
Code/manifest_priv_esc/         app.manifest (requireAdministrator) + embed_manifest.bat (mt.exe)
Code/persistence_xml/           scheduled-task XML + install/uninstall scripts (admin)
WinHost.exe                     the packed sample - single build output, next to BUILD.bat
```

# Build
Requirements: MSYS2 ucrt64 (g++, windres), Windows SDK (mt.exe), Python 3.
```
BUILD.bat          # outputs WinHost.exe only (BUILD.bat nopause for automation)
```
`WinHost.exe` is the SPack-packed sample (UAC manifest + masquerade VERSIONINFO
survive packing when using the resource-enabled stub). Intermediates are deleted.

# Regenerate secrets
```
python Code/tools/gen_enc.py <bot_token> <chat_id>   # regenerates enc_blobs.hpp + ai_decoy.hpp
python Code/tools/gen_hashes.py <dir> ...            # SHA-256 of analysis tools -> tools/tool_hashes.txt
```

# Optional helper (build on demand)
```
g++ -std=c++20 -O2 Code/src/selftest.cpp -o selftest.exe -lws2_32 -liphlpapi -ladvapi32 && strip selftest.exe
selftest.exe --nodelay             # 17 anti-analysis checks + verdict channel readout
```

# Build
Set up SPack like this
```
08:24 PM    <DIR>          .
08:23 PM             3,116 BUILD.bat
08:24 PM    <DIR>          Code
05:27 PM    <DIR>          SPacked
```

And run BUILD.bat
