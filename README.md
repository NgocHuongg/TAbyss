Educational purpose only.

# Structure
```
BUILD.bat                       one-shot build: compile + VERSIONINFO + UAC manifest + SPack pack
Code/src/                       sources (client.cpp, selftest.cpp, anti_env/anti_ai/obf/persistence/task_xml/enc_blobs/ai_decoy .hpp)
Code/tools/                     generators (gen_enc.py, gen_hashes.py) + string/hash data
Code/libs/nlohmann/             third-party JSON library
Code/manifest_priv_esc/         app.manifest (requireAdministrator) + embed_manifest.bat (mt.exe)
Code/persistence_xml/           scheduled-task XML + install/uninstall scripts (admin)
*.exe                           build output next to BUILD.bat (client.exe, client_lab.exe,
                                selftest.exe, client_packed.exe, client_lab_packed.exe)
```

# Build
Requirements: MSYS2 ucrt64 (g++, windres), Windows SDK (mt.exe), Python 3.
```
BUILD.bat          # build everything next to BUILD.bat (BUILD.bat nopause for automation)
```
`client_packed.exe` is the SPack-packed sample (UAC manifest + masquerade
VERSIONINFO survive packing when using the resource-enabled stub).

# Regenerate secrets
```
python Code/tools/gen_enc.py <bot_token> <chat_id>   # regenerates enc_blobs.hpp + ai_decoy.hpp
python Code/tools/gen_hashes.py <dir> ...            # SHA-256 of analysis tools -> tools/tool_hashes.txt
```

# Self-test
```
Code/bin/selftest.exe              # full run incl. the real 10-15 s LCG delay
Code/bin/selftest.exe --nodelay    # iterate quickly
Code/bin/selftest.exe --hashdemo <file>
Code/bin/selftest.exe --watch
```
