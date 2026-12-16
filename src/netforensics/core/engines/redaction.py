"""Keep secrets that travel in clear text out of the database.

Masked: values of URL query parameters, URL fragments, user information in
URLs, and the whole summary line of protocols whose summaries show passwords.
NOT masked: secrets inside a URL path, host names or DNS names. The original
capture always keeps the full data.
"""

from __future__ import annotations

import re

MASK = "***"
OMITTED_INFO = "[omitted: this protocol's summary can contain credentials]"

_CREDENTIAL_PROTOCOLS = ("FTP", "POP", "IMAP", "SMTP", "TELNET", "IRC")
_HTTP_PROTOCOLS = ("HTTP", "SSDP", "RTSP", "SIP")
_USERINFO = re.compile(r"(?<=://)[^/?#\s]*@")
_HTTP_VERSION = " HTTP/"


def redact_url(url: str) -> str:
    """Mask user information, every query value and the fragment."""
    url = _USERINFO.sub(f"{MASK}@", url)
    start = min((i for i in (url.find("?"), url.find("#")) if i >= 0), default=-1)
    if start < 0:
        return url
    path, tail = url[:start], url[start:]
    query, hash_mark, _fragment = tail.partition("#")
    if query:
        parts = []
        for part in query[1:].split("&"):
            name, equals, _value = part.partition("=")
            # A part without "=" may itself be a token.
            parts.append(f"{name}={MASK}" if equals else (MASK if part else ""))
        query = "?" + "&".join(parts)
    return path + query + (f"#{MASK}" if hash_mark else "")


def redact_info(info: str, protocol: str, is_http: bool) -> str:
    """Make TShark's summary column safe to store.

    The column escapes control characters differently from the URI field, so
    for HTTP-like traffic everything from the first ``?`` or ``#`` up to the
    last protocol version is treated as one query string. That may also hide a
    second request line in the same frame, which is the safe direction.
    """
    name = protocol.upper()
    if name.startswith(_CREDENTIAL_PROTOCOLS):
        return OMITTED_INFO
    info = _USERINFO.sub(f"{MASK}@", info)
    if not (is_http or name.startswith(_HTTP_PROTOCOLS) or _HTTP_VERSION in info):
        return info
    start = min((i for i in (info.find("?"), info.find("#")) if i >= 0), default=-1)
    if start < 0:
        return info
    end = info.rfind(_HTTP_VERSION)
    if end < start:
        end = len(info)
    return info[:start] + redact_url(info[start:end]) + info[end:]
