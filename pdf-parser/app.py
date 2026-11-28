"""
Nesthing Legal Guard — Standalone Hardened Legal PDF Parser (Apache-2.0)

Extracted from Nesthing Legal V2 and completely decoupled from cloud storage backends.
Features:
  - Two-column legal contract reading-order block sorting (PyMuPDF)
  - Deterministic table-to-Markdown conversion (pdfplumber)
  - Encrypted PDF circuit breaker (422 PDF_ENCRYPTED)
  - Configurable page & byte limits (422 PDF_TOO_MANY_PAGES / PDF_TOO_LARGE)
  - Global NUL-byte (\\u0000) sanitization to prevent Postgres JSONB crashes
  - Optional Vision OCR fallback for scanned legal pages (disabled by default for 100% offline use)
"""

import hashlib
import io
import os
from typing import List, Optional

import fitz  # PyMuPDF
import pdfplumber
from fastapi import FastAPI, File, Header, HTTPException, UploadFile
from pydantic import BaseModel

try:
    from google import genai
    from google.genai import types
except Exception:
    genai = None
    types = None

app = FastAPI(title="Nesthing Legal Guard — Hardened PDF Parser", version="0.1.0")

MAX_PDF_PAGES = int(os.getenv("MAX_PDF_PAGES", "40"))
MAX_FILE_BYTES = int(os.getenv("MAX_PDF_BYTES", str(20 * 1024 * 1024)))
PARSER_API_TOKEN = os.getenv("LEGAL_GUARD_PARSER_TOKEN", "")
GEMINI_API_KEY = os.getenv("GEMINI_API_KEY", "")
GEMINI_VISION_MODEL = os.getenv("LEGAL_GUARD_OCR_MODEL", "gemini-2.5-flash")


class LocalPathRequest(BaseModel):
    file_path: str
    expected_sha256: Optional[str] = None


def clean_text(value: str) -> str:
    return (value or "").replace("\x00", "").strip()


def verify_token(authorization: Optional[str], x_api_key: Optional[str]) -> None:
    if not PARSER_API_TOKEN:
        return
    token = (authorization or "").replace("Bearer ", "").strip() or (x_api_key or "").strip()
    if token != PARSER_API_TOKEN:
        raise HTTPException(status_code=401, detail={"code": "UNAUTHORIZED", "message": "Invalid parser token."})


def table_to_markdown(rows: List[List[Optional[str]]]) -> str:
    cleaned = [[clean_text(str(cell or "")).replace("\n", " ") for cell in row] for row in rows if row]
    if not cleaned:
        return ""
    col_count = max(len(r) for r in cleaned)
    norm = [r + [""] * (col_count - len(r)) for r in cleaned]
    header = "| " + " | ".join(norm[0]) + " |"
    sep = "| " + " | ".join(["---"] * col_count) + " |"
    body = ["| " + " | ".join(r) + " |" for r in norm[1:]]
    return "\n".join([header, sep] + body)


def sort_blocks_multicolumn(page: fitz.Page) -> str:
    """Sort text blocks in natural reading order, handling two-column legal layouts cleanly."""
    blocks = page.get_text("blocks")
    text_blocks = [b for b in blocks if len(b) >= 5 and str(b[4]).strip()]
    if not text_blocks:
        return ""

    mid_x = page.rect.width / 2.0
    left_cols = [b for b in text_blocks if b[2] <= mid_x + 20]
    right_cols = [b for b in text_blocks if b[0] >= mid_x - 20]
    spanning = [b for b in text_blocks if b not in left_cols and b not in right_cols]

    if len(left_cols) >= 3 and len(right_cols) >= 3 and len(spanning) <= max(2, len(text_blocks) // 4):
        spanning.sort(key=lambda b: (round(b[1], 1), round(b[0], 1)))
        left_cols.sort(key=lambda b: (round(b[1], 1), round(b[0], 1)))
        right_cols.sort(key=lambda b: (round(b[1], 1), round(b[0], 1)))
        ordered = spanning + left_cols + right_cols
    else:
        ordered = sorted(text_blocks, key=lambda b: (round(b[1], 1), round(b[0], 1)))

    return "\n\n".join(clean_text(str(b[4])) for b in ordered if clean_text(str(b[4])))


def ocr_page_optional(page: fitz.Page, page_num: int) -> str:
    if not (GEMINI_API_KEY and genai and types):
        return f"[Page {page_num}: Scanned image detected; offline mode active (no OCR API key configured)]"
    pix = page.get_pixmap(dpi=150)
    img_bytes = pix.tobytes("png")
    client = genai.Client(api_key=GEMINI_API_KEY)
    resp = client.models.generate_content(
        model=GEMINI_VISION_MODEL,
        contents=[
            types.Part.from_bytes(data=img_bytes, mime_type="image/png"),
            "Transcribe all text, tables (as Markdown tables), checkboxes, and handwritten notes from this legal document page verbatim. Preserve reading order.",
        ],
    )
    return clean_text(resp.text or "")


def parse_pdf_bytes(pdf_bytes: bytes, filename: Optional[str] = None, expected_sha256: Optional[str] = None) -> dict:
    if len(pdf_bytes) > MAX_FILE_BYTES:
        raise HTTPException(
            status_code=422,
            detail={"code": "PDF_TOO_LARGE", "message": f"PDF exceeds {MAX_FILE_BYTES // (1024 * 1024)} MB limit."},
        )

    actual_sha256 = hashlib.sha256(pdf_bytes).hexdigest()
    if expected_sha256 and actual_sha256.lower() != expected_sha256.lower():
        raise HTTPException(status_code=422, detail={"code": "SHA256_MISMATCH", "message": "PDF SHA-256 checksum mismatch."})

    try:
        doc = fitz.open(stream=pdf_bytes, filetype="pdf")
    except Exception as exc:
        raise HTTPException(status_code=422, detail={"code": "PDF_CORRUPTED", "message": f"Unable to open PDF: {exc}"})

    try:
        if doc.is_encrypted:
            raise HTTPException(
                status_code=422,
                detail={"code": "PDF_ENCRYPTED", "message": "Encrypted PDFs are not supported. Remove password protection first."},
            )

        page_count = len(doc)
        if page_count > MAX_PDF_PAGES:
            raise HTTPException(
                status_code=422,
                detail={
                    "code": "PDF_TOO_MANY_PAGES",
                    "message": f"PDF has {page_count} pages, exceeding the {MAX_PDF_PAGES}-page limit. Split schedules or submit core agreement pages.",
                },
            )

        page_texts = []
        ocr_pages = 0
        with pdfplumber.open(io.BytesIO(pdf_bytes)) as plumber_doc:
            for idx in range(page_count):
                fitz_page = doc[idx]
                ordered_text = sort_blocks_multicolumn(fitz_page)

                tables_md = []
                if idx < len(plumber_doc.pages):
                    for tbl in (plumber_doc.pages[idx].extract_tables() or []):
                        md = table_to_markdown(tbl)
                        if md:
                            tables_md.append(md)

                if len(ordered_text) < 30 and not tables_md:
                    ordered_text = ocr_page_optional(fitz_page, idx + 1)
                    ocr_pages += 1

                section = f"--- Page {idx + 1} ---\n{ordered_text}"
                if tables_md:
                    section += "\n\n[Extracted Tables]\n" + "\n\n".join(tables_md)
                page_texts.append(clean_text(section))

        full_text = clean_text("\n\n".join(page_texts))
        return {
            "ok": True,
            "filename": filename,
            "page_count": page_count,
            "ocr_pages": ocr_pages,
            "content_sha256": actual_sha256,
            "text_char_count": len(full_text),
            "extracted_text": full_text,
        }
    finally:
        doc.close()


@app.get("/health")
async def health():
    return {"ok": True, "service": "nesthing-legal-guard-pdf-parser", "offline_default": not bool(GEMINI_API_KEY)}


@app.post("/v1/parse/upload")
async def parse_uploaded_pdf(
    file: UploadFile = File(...),
    authorization: Optional[str] = Header(default=None),
    x_api_key: Optional[str] = Header(default=None),
):
    verify_token(authorization, x_api_key)
    pdf_bytes = await file.read()
    return parse_pdf_bytes(pdf_bytes, filename=file.filename)


@app.post("/v1/parse/local-path")
async def parse_local_pdf(
    req: LocalPathRequest,
    authorization: Optional[str] = Header(default=None),
    x_api_key: Optional[str] = Header(default=None),
):
    verify_token(authorization, x_api_key)
    if not os.path.isfile(req.file_path):
        raise HTTPException(status_code=404, detail={"code": "FILE_NOT_FOUND", "message": "Local PDF file not found."})
    with open(req.file_path, "rb") as f:
        pdf_bytes = f.read()
    return parse_pdf_bytes(pdf_bytes, filename=os.path.basename(req.file_path), expected_sha256=req.expected_sha256)
