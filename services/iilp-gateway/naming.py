"""Canonical IILP global and country-scoped name policy.

Names are identifiers, not DNS hostnames or physical network endpoints.
The resolver still uses approved transports (HTTPS/WSS/mTLS) after registry
authorization. Country scope is explicit and is never inferred from IP address.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from urllib.parse import urlsplit

ROOT_AUTHORITY = "infilink"
_COUNTRY_CODES = frozenset("""
AD AE AF AG AI AL AM AO AQ AR AS AT AU AW AX AZ BA BB BD BE BF BG BH BI BJ
BL BM BN BO BQ BR BS BT BV BW BY BZ CA CC CD CF CG CH CI CK CL CM CN CO CR
CU CV CW CX CY CZ DE DJ DK DM DO DZ EC EE EH ER ES ET FI FJ FK FM FO FR GA
GB GD GE GF GG GH GI GL GM GN GP GQ GR GS GT GU GW GY HK HM HN HR HT HU ID
IE IL IM IN IO IQ IR IS IT JE JM JO JP KE KG KH KI KM KN KP KR KW KY KZ LA
LB LC LI LK LR LS LT LU LV LY MA MC MD ME MF MG MH MK ML MM MN MO MP MQ MR
MS MT MU MV MW MX MY MZ NA NC NE NF NG NI NL NO NP NR NU NZ OM PA PE PF PG
PH PK PL PM PN PR PS PT PW PY QA RE RO RS RU RW SA SB SC SD SE SG SH SI SJ
SK SL SM SN SO SR SS ST SV SX SY SZ TC TD TF TG TH TJ TK TL TM TN TO TR TT
TV TW TZ UA UG UM US UY UZ VA VC VE VG VI VN VU WF WS YE YT ZA ZM ZW
""".split())
_RESERVED_NAMES = frozenset({
    "admin", "api", "auth", "infilink", "registry", "resolver", "root",
    "security", "support", "system", "www",
})
_LABEL = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")


class IILPNameError(ValueError):
    """Raised when an IILP name is not canonicalizable under v1 policy."""


@dataclass(frozen=True)
class IILPName:
    canonical: str
    name: str
    scope: str
    country_code: str | None
    path: tuple[str, ...]


def _validate_label(value: str, *, reserved: bool = False) -> str:
    label = value.lower()
    if not _LABEL.fullmatch(label):
        raise IILPNameError("Name segments must be 1-63 ASCII letters, digits or hyphens.")
    if reserved and label in _RESERVED_NAMES:
        raise IILPNameError("This name is reserved by the IILP namespace.")
    return label


def parse_iilp_name(value: str) -> IILPName:
    """Parse iilp://infilink/<name>[.<country-code>][/subpath...] v1 names."""
    if not isinstance(value, str) or not value or value != value.strip():
        raise IILPNameError("An IILP name is required.")
    if any(ord(char) < 33 or ord(char) > 126 for char in value):
        raise IILPNameError("IILP v1 names must use printable ASCII without whitespace.")
    if "\\" in value or "%" in value:
        raise IILPNameError("Backslashes and percent-encoding are not allowed in IILP v1 names.")

    parsed = urlsplit(value)
    if parsed.scheme.lower() != "iilp" or parsed.netloc.lower() != ROOT_AUTHORITY:
        raise IILPNameError("Use the iilp://infilink/ namespace authority.")
    if parsed.query or parsed.fragment or parsed.path.startswith("//") or parsed.path.endswith("/"):
        raise IILPNameError("Queries, fragments and empty path segments are not allowed.")
    if not parsed.path.startswith("/"):
        raise IILPNameError("The IILP name must include a path segment.")

    segments = parsed.path[1:].split("/")
    if not segments or any(not segment for segment in segments):
        raise IILPNameError("Empty name or path segments are not allowed.")

    first = segments[0].lower()
    country_code = None
    name_part = first
    if "." in first:
        if first.count(".") != 1:
            raise IILPNameError("Only one optional ISO country suffix is supported.")
        name_part, suffix = first.rsplit(".", 1)
        if suffix.upper() not in _COUNTRY_CODES:
            raise IILPNameError("Country suffix must be a valid ISO 3166-1 alpha-2 code.")
        country_code = suffix.upper()

    name = _validate_label(name_part, reserved=True)
    tail = tuple(_validate_label(segment) for segment in segments[1:])
    scope = "country" if country_code else "global"
    suffix = f".{country_code.lower()}" if country_code else ""
    canonical_path = "/".join((name + suffix, *tail))
    canonical = f"iilp://{ROOT_AUTHORITY}/{canonical_path}"
    return IILPName(canonical, name, scope, country_code, tail)


def format_iilp_name(name: str, country_code: str | None = None,
                     path: tuple[str, ...] | list[str] = ()) -> str:
    """Build a canonical name; omit country_code for the global namespace."""
    canonical_name = _validate_label(name, reserved=True)
    suffix = ""
    if country_code is not None:
        country = country_code.upper()
        if country not in _COUNTRY_CODES:
            raise IILPNameError("Country code must be a valid ISO 3166-1 alpha-2 code.")
        suffix = f".{country.lower()}"
    tail = tuple(_validate_label(segment) for segment in path)
    return f"iilp://{ROOT_AUTHORITY}/" + "/".join((canonical_name + suffix, *tail))


def naming_scope(country_code: str | None = None) -> tuple[str, str | None]:
    """Return global scope by default; country scope only on explicit selection."""
    if country_code is None or country_code == "":
        return "global", None
    country = country_code.upper()
    if country not in _COUNTRY_CODES:
        raise IILPNameError("Country code must be a valid ISO 3166-1 alpha-2 code.")
    return "country", country
