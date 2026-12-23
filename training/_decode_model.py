# -*- coding: utf-8 -*-
import json, base64, sys, struct, os
sys.stdout.reconfigure(encoding="utf-8")

u = json.load(open(os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "extension", "models", "url_trees.json"), encoding="utf-8"))


def dec(b64, dtype):
    raw = base64.b64decode(b64)
    return struct.unpack("<%d%s" % (len(raw) // struct.calcsize(dtype), dtype), raw)


feature = dec(u["arrays"]["feature"]["b64"], "i")
threshold = dec(u["arrays"]["threshold"]["b64"], "f")
left = dec(u["arrays"]["left"]["b64"], "i")
right = dec(u["arrays"]["right"]["b64"], "i")
value = dec(u["arrays"]["value"]["b64"], "f")
roots = dec(u["arrays"]["roots"]["b64"], "i")

print("nodal:", len(feature), len(threshold), len(left), len(right), len(value), "| roots:", len(roots))
print("roots[0..5]:", roots[:6])

# ilk agaci yazdir
def dump(root_idx, depth=0, maxd=8, seen=None):
    if seen is None:
        seen = set()
    if depth > maxd or root_idx in seen:
        return
    seen.add(root_idx)
    fi = feature[root_idx]
    if fi < 0:
        print("  " * depth + "leaf val=%.4f" % value[root_idx])
        return
    print("  " * depth + "f%d <= %.4f  L=%d R=%d (val=%.4f)" % (
        fi, threshold[root_idx], left[root_idx], right[root_idx], value[root_idx]))
    dump(left[root_idx], depth + 1, maxd, seen)
    dump(right[root_idx], depth + 1, maxd, seen)


print("--- ilk agac ---")
dump(roots[0], 0, 6)

# yaprak degeri istatistigi
leaves = [v for f_, v in zip(feature, value) if f_ < 0]
print("\nyaprak sayisi:", len(leaves), "| min=%.4f max=%.4f" % (min(leaves), max(leaves)))
print("internal value sifir mi:", all(v == 0.0 for f_, v in zip(feature, value) if f_ >= 0))

# calibration
cal = u["calibration"]
cx = dec(cal["x"], "f")
cy = dec(cal["y"], "f")
print("\ncalibration x: n=%d min=%.4f max=%.4f" % (len(cx), min(cx), max(cx)))
print("calibration y: n=%d min=%.4f max=%.4f" % (len(cy), min(cy), max(cy)))
print("threshold meta:", u.get("threshold"))