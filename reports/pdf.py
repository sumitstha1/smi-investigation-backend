from hashlib import sha256
from textwrap import wrap

PAGE_WIDTH = 612
PAGE_HEIGHT = 792
LEFT_MARGIN = 48
TOP_MARGIN = 48
FONT_SIZE = 10
LINE_HEIGHT = 14
MAX_CHARS_PER_LINE = 92
MAX_LINES_PER_PAGE = (PAGE_HEIGHT - (TOP_MARGIN * 2)) // LINE_HEIGHT


def _escape_pdf_text(text):
    return text.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")


def _wrap_lines(lines):
    output = []
    for line in lines:
        if line is None:
            output.append("")
            continue
        text = str(line)
        wrapped = wrap(text, width=MAX_CHARS_PER_LINE) or [""]
        output.extend(wrapped)
    return output


def _page_stream(lines):
    cursor_y = PAGE_HEIGHT - TOP_MARGIN
    content = ["BT", f"/F1 {FONT_SIZE} Tf", f"{LINE_HEIGHT} TL", f"1 0 0 1 {LEFT_MARGIN} {cursor_y} Tm"]
    first = True
    for line in lines:
        safe = _escape_pdf_text(line)
        if first:
            content.append(f"({safe}) Tj")
            first = False
        else:
            content.append(f"T* ({safe}) Tj")
    content.append("ET")
    return "\n".join(content).encode("utf-8")


def build_pdf_bytes(lines):
    wrapped = _wrap_lines(lines)
    pages = [wrapped[i : i + MAX_LINES_PER_PAGE] for i in range(0, len(wrapped) or 1, MAX_LINES_PER_PAGE)]
    if not pages:
        pages = [[""]]

    objects = []
    objects.append("<< /Type /Catalog /Pages 2 0 R >>")
    objects.append(None)
    objects.append("<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>")

    page_object_ids = []
    next_object_id = 4
    for page_lines in pages:
        content_stream = _page_stream(page_lines)
        content_obj_id = next_object_id
        page_obj_id = next_object_id + 1
        next_object_id += 2
        objects.append(f"<< /Length {len(content_stream)} >>\nstream\n{content_stream.decode('utf-8')}\nendstream")
        objects.append(
            f"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 {PAGE_WIDTH} {PAGE_HEIGHT}] /Resources << /Font << /F1 3 0 R >> >> /Contents {content_obj_id} 0 R >>"
        )
        page_object_ids.append(page_obj_id)

    kids = " ".join(f"{page_id} 0 R" for page_id in page_object_ids)
    objects[1] = f"<< /Type /Pages /Kids [{kids}] /Count {len(page_object_ids)} >>"

    pdf = [b"%PDF-1.4\n"]
    offsets = [0]
    for index, obj in enumerate(objects, start=1):
        offsets.append(sum(len(part) for part in pdf))
        pdf.append(f"{index} 0 obj\n{obj}\nendobj\n".encode("utf-8"))

    xref_offset = sum(len(part) for part in pdf)
    xref = [f"xref\n0 {len(objects) + 1}\n".encode("utf-8"), b"0000000000 65535 f \n"]
    for offset in offsets[1:]:
        xref.append(f"{offset:010d} 00000 n \n".encode("utf-8"))
    trailer = f"trailer\n<< /Size {len(objects) + 1} /Root 1 0 R >>\nstartxref\n{xref_offset}\n%%EOF\n".encode("utf-8")
    pdf.extend(xref)
    pdf.append(trailer)
    return b"".join(pdf)


def compute_sha256(data):
    return sha256(data).hexdigest()
