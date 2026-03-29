"""
Conversion utilities for Convert‑Hub.

Each function receives an input path and an output path,
performs the conversion, and raises an exception if something fails.
"""

import os
import subprocess
from pathlib import Path
from typing import Union

# ---------------------------------------------------------------------------
# PDF → DOCX (using pdf2docx)
# ---------------------------------------------------------------------------
def pdf_to_docx(input_path: Union[str, Path], output_path: Union[str, Path]) -> None:
    """
    Convert a PDF file to a DOCX file.
    Requires the `pdf2docx` library (already in requirements.txt).
    """
    from pdf2docx import Converter

    with Converter(str(input_path)) as converter:
        converter.convert(str(output_path), mode='best_fit')
    # pdf2docx leaves temporary files; ensure cleanup if needed


# ---------------------------------------------------------------------------
# CSV → Excel (using pandas)
# ---------------------------------------------------------------------------
def csv_to_excel(input_path: Union[str, Path], output_path: Union[str, Path]) -> None:
    """
    Convert a CSV file to an Excel workbook (.xlsx).
    Uses pandas, which depends on openpyxl/xlsxwriter (installed via requirements).
    """
    import pandas as pd

    df = pd.read_csv(input_path)
    with pd.ExcelWriter(output_path, engine="openpyxl") as writer:
        df.to_excel(writer, index=False)


# ---------------------------------------------------------------------------
# MP4 → GIF (using ffmpeg)
# ---------------------------------------------------------------------------
def mp4_to_gif(input_path: Union[str, Path], output_path: Union[str, Path]) -> None:
    """
    Convert an MP4 video to a GIF.
    Uses the external `ffmpeg` binary (must be installed on the host).
    """
    # Ensure output directory exists
    Path(output_path).parent.mkdir(parents=True, exist_ok=True)

    # Build ffmpeg command:
    #   -i input
    #   -vf "fps=10,scale=320:-1:flags=lanczos" -gifflags -transdiff
    #   output.gif
    cmd = [
        "ffmpeg",
        "-y",  # overwrite output
        "-i",
        str(input_path),
        "-vf",
        "fps=10,scale=320:-1:flags=lanczos",
        "-gifflags",
        "-transdiff",
        str(output_path),
    ]

    # Run ffmpeg and capture output for debugging
    result = subprocess.run(cmd, capture_output=True, text=True)
    if result.returncode != 0:
        raise RuntimeError(f"ffmpeg error: {result.stderr}")


# ---------------------------------------------------------------------------
# Additional placeholders for future converters
# ---------------------------------------------------------------------------
def docx_to_pdf(input_path: Union[str, Path], output_path: Union[str, Path]) -> None:
    """
    Placeholder – convert DOCX to PDF.
    Could use `docx2pdf` or LibreOffice in the future.
    """
    raise NotImplementedError("DOCX → PDF conversion not implemented yet")


def png_to_webp(input_path: Union[str, Path], output_path: Union[str, Path]) -> None:
    """
    Convert PNG to WebP using Pillow (already used in the main code).
    This function exists for consistency and future expansion.
    """
    from PIL import Image

    with Image.open(input_path) as img:
        img.save(output_path, "WEBP")