"""Package extension/ only. Never include the static malware research corpus."""
import hashlib
import json
import pathlib
import shutil
import time
import zipfile

root = pathlib.Path(__file__).resolve().parents[1]
extension = root / "extension"
manifest = json.loads((extension / "manifest.json").read_text(encoding="utf-8"))
dist = root / "dist"
dist.mkdir(exist_ok=True)
backup_dir = dist / ".backup"
backup_dir.mkdir(exist_ok=True)
output = dist / ("OltaAvcisi-" + manifest["version"] + "-client.zip")
if output.exists():
    shutil.copy2(output, backup_dir / (output.name + "." + str(time.time_ns()) + ".bak"))
    backups = sorted(backup_dir.glob(output.name + ".*.bak"), key=lambda p: p.stat().st_mtime, reverse=True)
    for old in backups[2:]:
        old.unlink()
with zipfile.ZipFile(output, "w", zipfile.ZIP_DEFLATED) as archive:
    for file in sorted(extension.rglob("*")):
        if not file.is_file() or file.suffix in (".tmp", ".bak") or file.name.endswith(".lock"):
            continue
        relative = file.relative_to(extension).as_posix()
        archive.write(file, relative)
with zipfile.ZipFile(output) as archive:
    assert "manifest.json" in archive.namelist()
    assert "workers/attachment_worker.mjs" in archive.namelist()
    assert not any(name.startswith(("tools/", "server/", "data/attachment_analyzer")) for name in archive.namelist())
    assert archive.testzip() is None
result = {"path": str(output), "bytes": output.stat().st_size,
          "sha256": hashlib.sha256(output.read_bytes()).hexdigest(), "files": len(archive.namelist()),
          "scope": "extension only; no malware research specimens or backend"}
print(json.dumps(result, indent=2))
