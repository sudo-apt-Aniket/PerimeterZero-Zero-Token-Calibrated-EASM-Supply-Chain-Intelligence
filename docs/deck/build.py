"""Rebuild docs/PerimeterZero_Deck.pptx + .pdf from the exported snapshot.

Needs pptxgenjs reachable by node (npm i pptxgenjs, or NODE_PATH) and LibreOffice (SOFFICE env or default path).
usage:  python docs/deck/build.py
"""
import os
import shutil
import subprocess
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
PPTX = ROOT / "docs" / "PerimeterZero_Deck.pptx"
subprocess.run(["node", str(ROOT / "docs/deck/build_deck.js"), str(ROOT / "frontend/public/data/snapshot.json"),
                str(PPTX), str(ROOT / "docs/screenshots")], check=True)
tmp = PPTX.with_suffix(".tmp")
with zipfile.ZipFile(PPTX) as a, zipfile.ZipFile(tmp, "w", zipfile.ZIP_DEFLATED) as b:
    for i in a.infolist():
        if not i.filename.endswith("/"):          # folder entries upset some cloud viewers
            b.writestr(i, a.read(i))
shutil.move(tmp, PPTX)
soffice = os.environ.get("SOFFICE", r"C:\Program Files\LibreOffice\program\soffice.exe")
subprocess.run([soffice, "--headless", "--convert-to", "pdf", str(PPTX), "--outdir", str(PPTX.parent)],
               check=True, capture_output=True)
print("deck + pdf rebuilt:", PPTX)
