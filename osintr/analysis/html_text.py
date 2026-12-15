"""Estrazione testo HTML con parser vero, non regexp (CodeQL py/bad-tag-filter)."""
from __future__ import annotations
from html.parser import HTMLParser
class _Text(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True); self.parts=[]; self.skip=0
    def handle_starttag(self,tag,attrs):
        if tag in ("script","style"): self.skip+=1
    def handle_endtag(self,tag):
        if tag in ("script","style") and self.skip: self.skip-=1
    def handle_data(self,data):
        if not self.skip: self.parts.append(data)
def html_to_text(html: str) -> str:
    p=_Text()
    try: p.feed(html or ""); p.close()
    except Exception: return ""
    return " ".join(" ".join(p.parts).split())
__all__=["html_to_text"]
