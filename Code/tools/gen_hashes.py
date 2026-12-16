import hashlib
import os
import sys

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
