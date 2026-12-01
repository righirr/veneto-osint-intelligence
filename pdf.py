"""A small PDF writer (standard library only) for Veneto's reports.

Uses the 14 standard PDF fonts (Helvetica, Helvetica-Bold, Courier), so nothing is embedded;
text is encoded as WinAnsi (cp1252), which covers Portuguese/Spanish/French accents. Layout
is a simple top-down flow with automatic page breaks, headings, paragraphs, key/value rows,
column lists and tables."""
import time
import zlib

_HELV = [278, 278, 355, 556, 556, 889, 667, 191, 333, 333, 389, 584, 278, 333, 278, 278] + [556] * 10 + \
        [278, 278, 584, 584, 584, 556, 1015, 667, 667, 722, 722, 667, 611, 778, 722, 278, 500, 667, 556, 833, 722, 778,
         667, 778, 722, 667, 611, 722, 667, 944, 667, 667, 611, 278, 278, 278, 469, 556, 333, 556, 556, 500, 556, 556,
         278, 556, 556, 222, 222, 500, 222, 833, 556, 556, 556, 556, 333, 500, 278, 556, 500, 722, 500, 500, 500, 334,
         260, 334, 584]
_HELVB = [278, 333, 474, 556, 556, 889, 722, 238, 333, 333, 389, 584, 278, 333, 278, 278] + [556] * 10 + \
         [333, 333, 584, 584, 584, 611, 975, 722, 722, 722, 722, 667, 611, 778, 722, 278, 556, 722, 611, 833, 722, 778,
          667, 778, 722, 667, 611, 722, 667, 944, 667, 667, 611, 333, 278, 333, 584, 556, 333, 556, 611, 556, 611, 556,
          333, 611, 611, 278, 278, 556, 278, 889, 611, 611, 611, 611, 389, 556, 333, 611, 556, 778, 556, 556, 500, 389,
          280, 389, 584]
FONTS = {"F1": "Helvetica", "F2": "Helvetica-Bold", "F3": "Courier"}
A4 = (595.28, 841.89)


def width(text, font, size):
    if font == "F3":
        return 0.6 * size * len(text)
    table = _HELVB if font == "F2" else _HELV
    w = 0
    for ch in text:
        o = ord(ch)
        w += table[o - 32] if 32 <= o <= 126 else 556
    return w * size / 1000


def _esc(text):
    b = text.encode("cp1252", "replace")
    return b.replace(b"\\", b"\\\\").replace(b"(", b"\\(").replace(b")", b"\\)")


def _rgb(c):
    c = c.lstrip("#")
    return " ".join(f"{int(c[i:i + 2], 16) / 255:.3f}" for i in (0, 2, 4))


def wrap(text, font, size, maxw):
    lines = []
    for para in str(text).split("\n"):
        words, cur = para.split(" "), ""
        for w in words:
            cand = (cur + " " + w) if cur else w
            if width(cand, font, size) <= maxw:
                cur = cand
                continue
            if cur:
                lines.append(cur)
            while width(w, font, size) > maxw and len(w) > 1:      # hard-break very long tokens
                cut = len(w)
                while cut > 1 and width(w[:cut], font, size) > maxw:
                    cut -= 1
                lines.append(w[:cut])
                w = w[cut:]
            cur = w
        lines.append(cur)
    return lines


class Doc:
    def __init__(self, title="", footer="", accent="#2a78d6"):
        self.pages, self.title, self.footer, self.accent = [], title, footer, accent
        self.W, self.H = A4
        self.margin = 44
        self.ops = None
        self.y = 0
        self.new_page()

    # primitives -----------------------------------------------------------------
    def new_page(self):
        self.ops = []
        self.pages.append(self.ops)
        self.y = self.H - self.margin
        if len(self.pages) > 1 and self.title:
            self.text(self.margin, self.H - 28, self.title, "F1", 8, "#777777")
            self.line(self.margin, self.H - 33, self.W - self.margin, self.H - 33, "#dddddd")
            self.y = self.H - 52

    def text(self, x, y, s, font="F1", size=10, color="#111111"):
        self.ops.append(f"BT {_rgb(color)} rg /{font} {size} Tf {x:.2f} {y:.2f} Td (".encode() + _esc(s) + b") Tj ET")

    def rect(self, x, y, w, h, color):
        self.ops.append(f"{_rgb(color)} rg {x:.2f} {y:.2f} {w:.2f} {h:.2f} re f".encode())

    def line(self, x1, y1, x2, y2, color="#cccccc", w=0.6):
        self.ops.append(f"{_rgb(color)} RG {w} w {x1:.2f} {y1:.2f} m {x2:.2f} {y2:.2f} l S".encode())

    def need(self, h):
        if self.y - h < self.margin + 18:
            self.new_page()

    # flow -------------------------------------------------------------------------
    @property
    def cw(self):
        return self.W - 2 * self.margin

    def banner(self, title, subtitle, meta):
        self.rect(0, self.H - 118, self.W, 118, "#14213d")
        self.rect(0, self.H - 122, self.W, 4, self.accent)
        self.text(self.margin, self.H - 50, title, "F2", 22, "#ffffff")
        self.text(self.margin, self.H - 72, subtitle, "F1", 11.5, "#d6deeb")
        self.text(self.margin, self.H - 98, meta, "F1", 8.5, "#aab6c8")
        self.y = self.H - 150

    def heading(self, s, count=None):
        self.need(40)
        self.y -= 10
        self.rect(self.margin, self.y - 4, 3, 16, self.accent)
        self.text(self.margin + 10, self.y, s, "F2", 13, "#14213d")
        if count is not None:
            self.text(self.margin + 16 + width(s, "F2", 13), self.y, f"({count})", "F1", 10, "#777777")
        self.y -= 10
        self.line(self.margin, self.y, self.W - self.margin, self.y, "#d9dee7")
        self.y -= 14

    def sub(self, s):
        self.need(24)
        self.text(self.margin, self.y, s, "F2", 10, "#333333")
        self.y -= 14

    def para(self, s, size=9.5, color="#222222", font="F1", indent=0):
        for ln in wrap(s, font, size, self.cw - indent):
            self.need(size + 4)
            self.text(self.margin + indent, self.y, ln, font, size, color)
            self.y -= size + 3.5
        self.y -= 2

    def kv(self, key, value, kw=120):
        lines = wrap(value or "-", "F1", 9.5, self.cw - kw)
        self.need(12 * len(lines))
        self.text(self.margin, self.y, key, "F2", 9.5, "#444444")
        for ln in lines:
            self.text(self.margin + kw, self.y, ln, "F1", 9.5, "#111111")
            self.y -= 12.5
        self.y -= 1.5

    def columns(self, items, cols=3, size=8.2, font="F3"):
        if not items:
            self.para("None found.", color="#777777")
            return
        colw = self.cw / cols
        rows = [items[i:i + cols] for i in range(0, len(items), cols)]
        for row in rows:
            self.need(size + 3.5)
            for i, it in enumerate(row):
                s = it
                while width(s, font, size) > colw - 6 and len(s) > 4:
                    s = s[:-2]
                if s != it:
                    s = s[:-1] + "~"
                self.text(self.margin + i * colw, self.y, s, font, size, "#111111")
            self.y -= size + 3.2
        self.y -= 4

    def table(self, headers, rows, widths, size=8.3):
        x0 = self.margin
        ws = [w * self.cw for w in widths]

        def head():
            self.need(18)
            self.rect(x0, self.y - 4, self.cw, 15, "#eef1f6")
            x = x0 + 3
            for h, w in zip(headers, ws):
                self.text(x, self.y, h, "F2", size, "#333333")
                x += w
            self.y -= 15
        head()
        for r in rows:
            cells = [wrap(str(c), "F1", size, w - 6) for c, w in zip(r, ws)]
            h = max(len(c) for c in cells) * (size + 2.8)
            if self.y - h < self.margin + 18:
                self.new_page()
                head()
            x = x0 + 3
            for c, w in zip(cells, ws):
                yy = self.y
                for ln in c:
                    self.text(x, yy, ln, "F1", size, "#111111")
                    yy -= size + 2.8
                x += w
            self.y -= h + 2
            self.line(x0, self.y + size - 1, x0 + self.cw, self.y + size - 1, "#eeeeee", 0.4)
        self.y -= 6

    # output --------------------------------------------------------------------------
    def bytes(self):
        n = len(self.pages)
        objs = {}
        # 1 catalog, 2 pages, 3-5 fonts, then (page, content) pairs
        fids = {}
        for i, (key, base) in enumerate(FONTS.items()):
            fids[key] = 3 + i
            objs[3 + i] = (f"<< /Type /Font /Subtype /Type1 /BaseFont /{base} "
                           f"{'/Encoding /WinAnsiEncoding ' if key != 'F3' else '/Encoding /WinAnsiEncoding '}>>").encode()
        res = "<< /Font << " + " ".join(f"/{k} {v} 0 R" for k, v in fids.items()) + " >> >>"
        kids = []
        for i, ops in enumerate(self.pages):
            pid, cid = 6 + 2 * i, 7 + 2 * i
            kids.append(f"{pid} 0 R")
            foot = []
            if self.footer:
                foot.append(f"BT 0.5 0.5 0.5 rg /F1 7.5 Tf {self.margin} 22 Td (".encode() + _esc(self.footer) + b") Tj ET")
            pg = f"Page {i + 1} of {n}"
            foot.append(f"BT 0.5 0.5 0.5 rg /F1 7.5 Tf {self.W - self.margin - width(pg, 'F1', 7.5):.2f} 22 Td ({pg}) Tj ET".encode())
            stream = zlib.compress(b"\n".join(ops + foot))
            objs[pid] = (f"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 {self.W} {self.H}] /Resources {res} "
                         f"/Contents {cid} 0 R >>").encode()
            objs[cid] = f"<< /Length {len(stream)} /Filter /FlateDecode >>\nstream\n".encode() + stream + b"\nendstream"
        objs[1] = b"<< /Type /Catalog /Pages 2 0 R >>"
        objs[2] = f"<< /Type /Pages /Kids [{' '.join(kids)}] /Count {n} >>".encode()
        info_id = max(objs) + 1
        objs[info_id] = b"<< /Title (" + _esc(self.title) + b") /Producer (Veneto OSINT) /CreationDate (D:" + \
            time.strftime("%Y%m%d%H%M%S").encode() + b") >>"
        out = bytearray(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
        offsets = {}
        for oid in sorted(objs):
            offsets[oid] = len(out)
            out += f"{oid} 0 obj\n".encode() + objs[oid] + b"\nendobj\n"
        xref = len(out)
        size = max(objs) + 1
        out += f"xref\n0 {size}\n0000000000 65535 f \n".encode()
        for oid in range(1, size):
            out += f"{offsets.get(oid, 0):010d} 00000 {'n' if oid in offsets else 'f'} \n".encode()
        out += f"trailer\n<< /Size {size} /Root 1 0 R /Info {info_id} 0 R >>\nstartxref\n{xref}\n%%EOF\n".encode()
        return bytes(out)
