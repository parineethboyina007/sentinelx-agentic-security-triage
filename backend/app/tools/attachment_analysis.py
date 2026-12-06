"""Static attachment METADATA inspection. Attachments are never opened or executed."""
from __future__ import annotations

from app.ai.schemas import AlertIn, AttachmentMeta, Signal, ToolResult

DANGEROUS = {"exe", "scr", "js", "jse", "vbs", "vbe", "bat", "cmd", "ps1", "jar", "msi", "iso", "img", "lnk", "hta", "wsf", "com", "pif", "dll"}
MACRO = {"docm", "xlsm", "pptm", "dotm", "xlam"}
ARCHIVE = {"zip", "rar", "7z", "gz", "tar", "cab"}
HTML = {"html", "htm", "svg", "xhtml", "shtml"}
DOCS = {"pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "txt", "csv", "png", "jpg", "jpeg", "gif", "ics"}


def inspect_one(att: AttachmentMeta) -> list[Signal]:
    name = att.filename.lower()
    parts = name.split(".")
    ext = parts[-1] if len(parts) > 1 else ""
    sigs: list[Signal] = []

    def add(code, w, desc):
        sigs.append(Signal(code=code, category="attachment", weight=w, description=desc, evidence=att.filename))

    if len(parts) >= 3 and ext in DANGEROUS | MACRO | ARCHIVE | HTML and parts[-2] in DOCS | {"invoice", "doc", "pdf"}:
        add("attachment_double_extension", 35, f"Double extension '.{parts[-2]}.{ext}' disguises file type")
    if ext in DANGEROUS:
        add("attachment_dangerous_extension", 40, f"Executable/script file type '.{ext}'")
    elif ext in MACRO or att.contains_macros:
        add("attachment_macro_enabled", 25, "Macro-enabled Office document")
    elif ext in HTML:
        add("attachment_html", 20, "HTML/SVG attachment (common credential-harvesting / smuggling vector)")
    elif ext in ARCHIVE:
        add("attachment_archive", 6, "Archive attachment (contents not inspected)")
    if att.password_protected:
        add("attachment_password_protected", 20, "Password-protected file prevents content scanning")
    if att.mime_type and ext in DOCS and att.mime_type.lower() in {"application/x-msdownload", "application/x-dosexec", "application/octet-stream"} and ext != "":
        add("attachment_mime_mismatch", 20, f"Declared MIME '{att.mime_type}' inconsistent with extension '.{ext}'")
    if att.size_bytes is not None and ext in DANGEROUS and att.size_bytes < 5_000:
        add("attachment_tiny_executable", 5, "Very small executable/script (possible downloader stub)")
    return sigs


def inspect_attachments(alert: AlertIn) -> ToolResult:
    if not alert.attachments:
        return ToolResult(tool="inspect_attachment_metadata", summary="No attachments supplied", data={"count": 0})
    sigs, rows = [], []
    for a in alert.attachments:
        s = inspect_one(a)
        sigs += s
        rows.append({"filename": a.filename, "size_bytes": a.size_bytes, "indicators": [x.code for x in s]})
    return ToolResult(tool="inspect_attachment_metadata",
                      summary=f"{len(alert.attachments)} attachment(s): {len(sigs)} indicator(s) (metadata only; files never opened)",
                      signals=sigs, data={"count": len(rows), "attachments": rows},
                      unavailable=["Attachment content/sandbox detonation not performed - metadata analysis only"])
