"""AttackPath Analyzer - Arabic + Latin text rendering for pygame.

pygame draws text left to right and has no idea about Arabic letter joining.
So every label is rendered with Pillow (FreeType + HarfBuzz through raqm),
which does real shaping and the bidi algorithm, and the result is handed to
pygame as a surface.  Surfaces are cached, so a 900-frame video renders each
label once.

Mixed Arabic/English labels ("مسار A* أرخص") work because the whole string
goes through the same bidi pass.
"""

from __future__ import annotations

import os
from typing import Dict, Tuple

import pygame
from PIL import Image, ImageDraw, ImageFont, features

_HAS_RAQM = features.check_feature("raqm")
if not _HAS_RAQM:
    try:
        import arabic_reshaper
        from bidi.algorithm import get_display
    except ImportError:
        arabic_reshaper = None
        get_display = None

_WEIGHT_NAMES = {
    200: "ExtraLight",
    300: "Light",
    400: "Regular",
    500: "Medium",
    600: "SemiBold",
    700: "Bold",
    800: "ExtraBold",
    900: "Black",
}


def is_rtl(text: str) -> bool:
    for ch in text:
        if "\u0600" <= ch <= "\u06ff" or "\u0750" <= ch <= "\u077f":
            return True
    return False


class TextRenderer:
    def __init__(self, font_path: str, cache_limit: int = 6000):
        if not os.path.exists(font_path):
            # Cairo.ttf is the project's preferred font, but it may not have
            # been included in a fresh checkout. Arial covers both the Latin
            # host abbreviations and Arabic labels used by this interface.
            fallback_fonts = (
                "/System/Library/Fonts/Supplemental/Arial.ttf",
                "/Library/Fonts/Arial.ttf",
                "/System/Library/Fonts/SFArabic.ttf",
                "/System/Library/Fonts/GeezaPro.ttc",
            )
            font_path = next(
                (candidate for candidate in fallback_fonts if os.path.exists(candidate)),
                font_path,
            )
        if not os.path.exists(font_path):
            raise FileNotFoundError(
                f"Font not found: {font_path}. Add fonts/Cairo.ttf or install a supported system font."
            )
        self.path = font_path
        self.cache_limit = cache_limit
        self._fonts: Dict[Tuple[int, int], ImageFont.FreeTypeFont] = {}
        self._cache: Dict[Tuple[str, int, tuple, int], pygame.Surface] = {}

    # -- fonts --------------------------------------------------------------
    def _font(self, size: int, weight: int) -> ImageFont.FreeTypeFont:
        key = (size, weight)
        f = self._fonts.get(key)
        if f is not None:
            return f
        layout = ImageFont.Layout.RAQM if _HAS_RAQM else ImageFont.Layout.BASIC
        f = ImageFont.truetype(self.path, size, layout_engine=layout)
        try:
            f.set_variation_by_name(_WEIGHT_NAMES.get(weight, "Regular"))
        except Exception:
            pass
        self._fonts[key] = f
        return f

    # -- rendering ----------------------------------------------------------
    def surface(self, text: str, size: int, color=(235, 239, 246), weight: int = 400) -> pygame.Surface:
        key = (text, size, tuple(color), weight)
        cached = self._cache.get(key)
        if cached is not None:
            return cached

        font = self._font(size, weight)
        rtl = is_rtl(text)
        if _HAS_RAQM:
            display_text = text
            kwargs = {"direction": "rtl" if rtl else "ltr"}
            if rtl:
                kwargs["language"] = "ar"
                kwargs["anchor"] = "la"
        elif rtl and arabic_reshaper and get_display:
            # Pillow's basic layout cannot shape Arabic. Reshape the letters
            # and apply the Unicode bidi algorithm before drawing left-to-right.
            display_text = get_display(arabic_reshaper.reshape(text))
            kwargs = {}
        elif rtl:
            raise RuntimeError(
                "Arabic text rendering needs libraqm or the packages "
                "arabic-reshaper and python-bidi. Install them with: "
                "python -m pip install arabic-reshaper python-bidi"
            )
        else:
            display_text = text
            kwargs = {}
        box = font.getbbox(display_text, **kwargs)
        w = max(1, box[2] - box[0])
        h = max(1, box[3] - box[1])
        img = Image.new("RGBA", (w + 4, h + 4), (0, 0, 0, 0))
        draw = ImageDraw.Draw(img)
        draw.text((2 - box[0], 2 - box[1]), display_text, font=font,
                  fill=tuple(color) + (255,), **kwargs)
        surf = pygame.image.fromstring(img.tobytes(), img.size, "RGBA")
        try:                      # convert_alpha() needs a display mode; headless runs have none
            surf = surf.convert_alpha()
        except pygame.error:
            pass
        if len(self._cache) > self.cache_limit:
            self._cache.clear()
        self._cache[key] = surf
        return surf

    # -- blitting -----------------------------------------------------------
    def blit(self, target: pygame.Surface, text: str, pos, size: int,
             color=(235, 239, 246), weight: int = 400,
             align: str = "left", alpha: int = 255) -> Tuple[int, int]:
        surf = self.surface(text, size, color, weight)
        w, h = surf.get_size()
        x, y = pos
        if align == "center":
            x -= w // 2
        elif align == "right":
            x -= w
        if alpha < 255:
            surf = surf.copy()
            surf.set_alpha(alpha)
        target.blit(surf, (int(x), int(y)))
        return w, h

    def width(self, text: str, size: int, weight: int = 400) -> int:
        return self.surface(text, size, (255, 255, 255), weight).get_width()

    def wrap(self, text: str, size: int, max_width: int, weight: int = 400):
        """Greedy word wrap that measures with the real font."""
        words = text.split(" ")
        lines, current = [], ""
        for word in words:
            trial = f"{current} {word}".strip()
            if self.width(trial, size, weight) <= max_width or not current:
                current = trial
            else:
                lines.append(current)
                current = word
        if current:
            lines.append(current)
        return lines
