"""Team A inventory only. Assembler spellings, options and register widths
numbers are unverified probe hypotheses, not architectural evidence.
"""

import re


# (family, feature, size, neutral operands) -> proposed assembler operands.
_TEMPLATES = {
    ("crx", "crx", 2, "<rs>,<rd>"): "r{},r{}",
    ("crx", "crx", 4, "<rs>,<rd>"): "r{},r{}",
    ("fr30", "fr30", 2, "<rs>,<rd>"): "r{},r{}",
    ("fr30", "fr30", 2, "<rs>,@<rd>"): "r{},@r{}",
    ("iq2000", "iq2000", 4, "<rd>,<rs>"): "%{},%{}",
    ("iq2000", "iq2000", 4, "<rt>,<rd>"): "%{},%{}",
    ("iq2000", "iq2000", 4, "<rd>,<rt>"): "%{},%{}",
    ("iq2000", "alias", 4, "<rd>,<rt>"): "%{},%{}",
    ("mcore", "mcore", 2, "<rx>,<ry>"): "r{},r{}",
    ("mcore", "alias", 2, "<rx>,<ry>"): "r{},r{}",
    ("mep", "mep", 2, "<rn>,<rm>"): "${},${}",
    ("mep", "mep", 2, "<rn>,(<rm>)"): "${},(${})",
    ("mn10300", "am33", 3, "<rm>,<rn>"): "r{},r{}",
}

# Control, one bit toggled at a time in each operand, then mixed changes.
# Keep operands distinct and at least one number below eight in every pair.
_PAIRS = (
    (1, 2),
    (0, 2), (3, 2), (5, 2), (9, 2),
    (1, 3), (1, 0), (1, 6), (1, 10),
    (9, 6), (5, 10), (7, 4), (4, 7),
)


def register_probes(record, width, *, exhaustive=False):
    """Yield (one-based form index, flags, samples) for missing operand tables."""
    family = record["family"]
    flags = ("-mam33",) if family == "mn10300" else ()
    if width not in (4, 5):
        raise ValueError("unsupported register probe width")
    if exhaustive:
        numbers = range(1 << width)
        pairs = [(a, b) for a in numbers for b in numbers]
    else:
        pairs = _PAIRS if width == 4 else _PAIRS + ((17, 2), (1, 18), (20, 11), (13, 21))
    for index, form in enumerate(record["forms"], 1):
        if "operands" in form:
            continue
        name, _, operands = form["syntax"].partition(" ")
        template = _TEMPLATES.get((family, form["feature"], form["size"], operands))
        if template is None:
            continue
        if name != form["mnemonic"] or not re.fullmatch(r"[a-z][a-z0-9]*|muls\.h", name):
            raise ValueError(f"{family}: invalid register probe mnemonic at form #{index}")
        samples = {pair: f"{name} {template.format(*pair)}" for pair in pairs}
        yield index, flags, samples
