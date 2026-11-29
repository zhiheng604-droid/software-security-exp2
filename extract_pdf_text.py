from pathlib import Path
from pypdf import PdfReader

root = Path(__file__).resolve().parent
pdf_path = root / "实验 2 讲解 2026.pdf"
reader = PdfReader(pdf_path)
output = []
for index, page in enumerate(reader.pages, start=1):
    output.append(f"\n\n===== 第 {index} 页 =====\n")
    output.append(page.extract_text() or "[未提取到文本]")
text = "".join(output)
(root / "实验 2 讲解 2026.txt").write_text(text, encoding="utf-8")
print(f"pages={len(reader.pages)}")
print(f"text_chars={len(text)}")
