import hashlib
import os
import sys

# Collects SHA-256 hashes of analysis-tool executables for tool_hashes.txt.
# Run it against the tool folders on your FlareVM / analysis machine:
#   python tools/gen_hashes.py C:\Tools\Sysinternals C:\Tools\FakeNet C:\path\wireshark.exe
# Output lines are already in tools/tool_hashes.txt format (paste + re-run tools/gen_enc.py).

def sha256(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def main() -> None:
    if len(sys.argv) < 2:
        print("Usage: python gen_hashes.py <file-or-dir> [...]")
        sys.exit(1)
    for arg in sys.argv[1:]:
        if os.path.isfile(arg):
            files = [arg]
        elif os.path.isdir(arg):
            files = []
            for root, _dirs, names in os.walk(arg):
                for n in sorted(names):
                    if n.lower().endswith(".exe"):
                        files.append(os.path.join(root, n))
        else:
            print(f"# skipped (not found): {arg}", file=sys.stderr)
            continue
        for path in files:
            print(f"{sha256(path)} # {os.path.basename(path)}")


if __name__ == "__main__":
    main()
