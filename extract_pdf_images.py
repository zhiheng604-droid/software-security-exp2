from pathlib import Path
from pypdf import PdfReader

root = Path(__file__).resolve().parent
out_dir = root / "pdf_images"
out_dir.mkdir(exist_ok=True)
reader = PdfReader(root / "实验 2 讲解 2026.pdf")
pages = [5, 17, 18, 21, 23, 24, 25, 27, 29, 30, 32, 33, 35, 37, 38, 41, 42, 45, 47, 48, 50, 51, 54, 55, 57, 58, 60, 61, 69, 70, 72, 73, 74]
for page_number in pages:
    page = reader.pages[page_number - 1]
    for index, image in enumerate(page.images, start=1):
        path = out_dir / f"page_{page_number:03d}_image_{index:02d}_{image.name}"
        path.write_bytes(image.data)
        print(f"{path.name}\t{len(image.data)} bytes")
