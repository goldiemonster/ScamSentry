import re
import unicodedata


def normalize(text):
    text = unicodedata.normalize("NFKC", text).casefold()
    text = "".join(c for c in text if unicodedata.category(c) != "Cf")
    return re.sub(r"\s+", " ", text).strip()


def insufficient(text):
    letters = [c for c in text if c.isalpha()]
    return len(letters) < 12 or sum(c.isascii() for c in letters) / max(len(letters), 1) < .75
