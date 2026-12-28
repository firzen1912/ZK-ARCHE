"""Emit C11 compound literals so the host test needs no JSON library."""
import json
import sys


def array(value, length=None):
    data = bytes.fromhex(value)
    if length is not None and len(data) != length:
        raise ValueError("unexpected field length")
    return '(const uint8_t *)"' + "".join(f"\\x{b:02x}" for b in data) + '"'


with open(sys.argv[1]) as f:
    vectors = json.load(f)
print("check_h(" + array(vectors["H"], 32) + ");")
for row in vectors["cases"]:
    n = len(row["roles"])
    roles = ",".join(f"UINT64_C({r})" for r in row["roles"])
    args = [f"(const uint64_t[]){{{roles}}}", str(n), f'UINT64_C({row["role"]})']
    for key in ("blind", "commitment", "sid"):
        args.append(array(row[key], 32))
    for key in ("m1", "m2", "device_cred"):
        args.extend([array(row[key]), str(len(bytes.fromhex(row[key])))])
    args.append(array("".join(row["draws"]), 64 * (1 + 2 * n)))
    args.append(array(row["proof"], 64 * n))
    print("check_case(" + ",".join(args) + ");")
    for bad in row["negative"]:
        print("reject(" + array(bad, 64 * n) + ");")
