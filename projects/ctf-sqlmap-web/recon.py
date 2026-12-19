"""Small page-recon and single-request helpers for the local CTF workbench."""

from __future__ import annotations

import re
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from html.parser import HTMLParser
from http.cookiejar import CookieJar
from typing import Any


def _normalise_headers(raw: str) -> list[tuple[str, str]]:
    rows: list[tuple[str, str]] = []
    for line in raw.replace("\r\n", "\n").replace("\r", "\n").split("\n"):
        line = line.strip()
        if not line or ":" not in line:
            continue
        name, value = line.split(":", 1)
        name = name.strip()
        value = value.strip()
        if name and "\n" not in value and "\r" not in value:
            rows.append((name, value))
    return rows


def _decode_body(raw: bytes, charset: str) -> str:
    for encoding in (charset, "utf-8", "gb18030"):
        if not encoding:
            continue
        try:
            return raw.decode(encoding)
        except (LookupError, UnicodeDecodeError):
            continue
    return raw.decode("utf-8", "replace")


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class HttpSession:
    def __init__(
        self,
        *,
        cookie: str = "",
        headers: str = "",
        timeout: float = 10.0,
        follow_redirects: bool = True,
    ) -> None:
        self.timeout = timeout
        self.cookies = CookieJar()
        self.headers: dict[str, str] = {
            "User-Agent": (
                "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
                "AppleWebKit/537.36 (KHTML, like Gecko) "
                "Chrome/131.0.0.0 Safari/537.36"
            ),
            "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
        }
        for name, value in _normalise_headers(headers):
            if name.lower() == "host":
                continue
            self.headers[name] = value
        if cookie and not any(name.lower() == "cookie" for name in self.headers):
            self.headers["Cookie"] = cookie
        handlers: list[Any] = [urllib.request.HTTPCookieProcessor(self.cookies)]
        if not follow_redirects:
            handlers.append(_NoRedirect())
        self.opener = urllib.request.build_opener(*handlers)

    def request(
        self,
        method: str,
        url: str,
        body: str = "",
        extra_headers: dict[str, str] | None = None,
    ) -> dict[str, Any]:
        start = time.monotonic()
        headers = dict(self.headers)
        if extra_headers:
            headers.update(extra_headers)
        data: bytes | None = None
        if method == "POST":
            data = body.encode("utf-8")
            if not any(name.lower() == "content-type" for name in headers):
                stripped = body.lstrip()
                if stripped.startswith("{") or stripped.startswith("["):
                    headers["Content-Type"] = "application/json"
                elif body:
                    headers["Content-Type"] = "application/x-www-form-urlencoded"
        request = urllib.request.Request(url, data=data, headers=headers, method=method)
        status = 0
        raw = b""
        response_headers: list[tuple[str, str]] = []
        final_url = url
        error_message = ""
        try:
            response = self.opener.open(request, timeout=self.timeout)
            with response:
                status = getattr(response, "status", 200)
                raw = response.read(1_000_000)
                final_url = response.geturl()
                response_headers = list(response.headers.items())
                charset = response.headers.get_content_charset() or ""
        except urllib.error.HTTPError as exc:
            status = exc.code
            final_url = exc.geturl() if hasattr(exc, "geturl") else url
            try:
                raw = exc.read(1_000_000)
            except Exception:
                raw = b""
            response_headers = list(exc.headers.items()) if exc.headers else []
            charset = exc.headers.get_content_charset() if exc.headers else ""
        except Exception as exc:  # noqa: BLE001 - surfaced as JSON error
            error_message = str(exc)
            charset = ""
        elapsed_ms = int((time.monotonic() - start) * 1000)
        body_text = _decode_body(raw, charset or "")
        return {
            "status": status,
            "headers": response_headers,
            "body": body_text,
            "body_bytes": len(raw),
            "elapsed_ms": elapsed_ms,
            "final_url": final_url,
            "cookies": [
                {"name": cookie.name, "value": cookie.value}
                for cookie in self.cookies
            ],
            "error": error_message,
        }


@dataclass
class FormField:
    name: str
    type: str = "text"
    value: str = ""


@dataclass
class DiscoveredForm:
    action: str
    method: str
    fields: list[FormField] = field(default_factory=list)
    has_submit: bool = False


class _PageParser(HTMLParser):
    def __init__(self, base_url: str) -> None:
        super().__init__(convert_charrefs=True)
        self.base_url = base_url
        self.base_href = base_url
        self.forms: list[DiscoveredForm] = []
        self.links: list[dict[str, Any]] = []
        self.comments: list[str] = []
        self.title_parts: list[str] = []
        self._form: DiscoveredForm | None = None
        self._textarea_name: str | None = None
        self._textarea_parts: list[str] = []
        self._select_name: str | None = None
        self._select_options: list[str] = []
        self._select_selected: str | None = None
        self._link_href: str | None = None
        self._link_text: list[str] = []
        self._in_title = False

    def _resolve(self, value: str) -> str:
        return urllib.parse.urljoin(self.base_href, value)

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        attrs_map = {name.lower(): (value or "") for name, value in attrs}
        if tag == "base":
            href = attrs_map.get("href")
            if href:
                self.base_href = self._resolve(href)
            return
        if tag == "title":
            self._in_title = True
            return
        if tag == "form":
            action = attrs_map.get("action", "")
            method = (attrs_map.get("method") or "GET").upper()
            if method not in {"GET", "POST"}:
                method = "GET"
            self._form = DiscoveredForm(
                action=self._resolve(action) if action else self.base_url,
                method=method,
            )
            return
        if tag == "input" and self._form is not None:
            name = attrs_map.get("name", "")
            if not name:
                return
            input_type = (attrs_map.get("type") or "text").lower()
            value = attrs_map.get("value", "")
            if input_type in {"submit", "button", "image", "reset"}:
                self._form.has_submit = True
                return
            self._form.fields.append(FormField(name, input_type, value))
            return
        if tag == "textarea" and self._form is not None:
            name = attrs_map.get("name", "")
            if name:
                self._textarea_name = name
                self._textarea_parts = []
            return
        if tag == "select" and self._form is not None:
            name = attrs_map.get("name", "")
            if name:
                self._select_name = name
                self._select_options = []
                self._select_selected = None
            return
        if tag == "option" and self._select_name is not None:
            value = attrs_map.get("value", "")
            self._select_options.append(value)
            if "selected" in attrs_map:
                self._select_selected = value
            return
        if tag == "a":
            href = attrs_map.get("href", "")
            if href and not href.lower().startswith(("javascript:", "#")):
                self._link_href = href
                self._link_text = []

    def handle_data(self, data: str) -> None:
        if self._in_title:
            self.title_parts.append(data)
        if self._textarea_name is not None:
            self._textarea_parts.append(data)
        if self._link_href is not None:
            self._link_text.append(data)

    def handle_comment(self, data: str) -> None:
        text = re.sub(r"\s+", " ", data).strip()
        if text and len(self.comments) < 30:
            self.comments.append(text[:300])

    def handle_endtag(self, tag: str) -> None:
        if tag == "title":
            self._in_title = False
        elif tag == "textarea":
            if self._form is not None and self._textarea_name:
                self._form.fields.append(
                    FormField(
                        self._textarea_name,
                        "textarea",
                        "".join(self._textarea_parts).strip(),
                    )
                )
            self._textarea_name = None
            self._textarea_parts = []
        elif tag == "select":
            if self._form is not None and self._select_name:
                selected = self._select_selected
                if selected is None and self._select_options:
                    selected = self._select_options[0]
                self._form.fields.append(
                    FormField(self._select_name, "select", selected or "")
                )
            self._select_name = None
            self._select_options = []
            self._select_selected = None
        elif tag == "form":
            if self._form is not None:
                self.forms.append(self._form)
                self._form = None
        elif tag == "a":
            if self._link_href is not None:
                absolute = self._resolve(self._link_href)
                parts = urllib.parse.urlsplit(absolute)
                if parts.scheme in {"http", "https"}:
                    self.links.append(
                        {
                            "url": absolute,
                            "text": re.sub(r"\s+", " ", "".join(self._link_text)).strip()[:120],
                            "params": [name for name, _ in urllib.parse.parse_qsl(parts.query, keep_blank_values=True)],
                        }
                    )
            self._link_href = None
            self._link_text = []


def _suggested_values(form: DiscoveredForm) -> list[tuple[str, str]]:
    values: list[tuple[str, str]] = []
    for item in form.fields:
        if item.type in {"checkbox", "radio"}:
            continue
        value = item.value
        if item.type in {"text", "password", "email", "search", "number", "url"}:
            value = value or "1"
        values.append((item.name, value))
    return values


def discover(target_url: str, *, cookie: str = "", headers: str = "", timeout: float = 10.0) -> dict[str, Any]:
    session = HttpSession(cookie=cookie, headers=headers, timeout=timeout, follow_redirects=True)
    result = session.request("GET", target_url)
    if result["status"] == 0 and result["error"]:
        raise RuntimeError(result["error"])
    parser = _PageParser(result["final_url"] or target_url)
    parser.feed(result["body"])
    forms: list[dict[str, Any]] = []
    for form in parser.forms:
        values = _suggested_values(form)
        if form.method == "GET":
            action_parts = urllib.parse.urlsplit(form.action)
            query = urllib.parse.urlencode(values)
            if query:
                action_parts = action_parts._replace(query=query)
            suggested = {
                "method": "GET",
                "url": urllib.parse.urlunsplit(action_parts),
                "body": "",
                "content_type": "",
            }
        else:
            suggested = {
                "method": "POST",
                "url": form.action,
                "body": urllib.parse.urlencode(values),
                "content_type": "application/x-www-form-urlencoded",
            }
        forms.append(
            {
                "action": form.action,
                "method": form.method,
                "fields": [
                    {"name": field.name, "type": field.type, "value": field.value}
                    for field in form.fields
                ],
                "has_submit": form.has_submit,
                "suggested": suggested,
            }
        )
    return {
        "url": result["final_url"],
        "status": result["status"],
        "headers": result["headers"],
        "cookies": result["cookies"],
        "title": re.sub(r"\s+", " ", "".join(parser.title_parts)).strip(),
        "forms": forms,
        "links": parser.links[:80],
        "comments": parser.comments,
    }


def _find_flags(text: str, flag_re: re.Pattern[str]) -> list[str]:
    flags: list[str] = []
    for match in flag_re.finditer(text):
        value = match.group(1) if match.lastindex == 1 else match.group(0)
        if value and value not in flags:
            flags.append(value)
    return flags


def send_request(
    *,
    method: str,
    url: str,
    body: str = "",
    cookie: str = "",
    headers: str = "",
    timeout: float = 10.0,
    follow_redirects: bool = True,
    flag_re: re.Pattern[str],
    extra_headers: str = "",
) -> dict[str, Any]:
    method = method.upper()
    if method not in {"GET", "POST"}:
        raise ValueError("方法只支持 GET 或 POST")
    session = HttpSession(
        cookie=cookie,
        headers=headers,
        timeout=timeout,
        follow_redirects=follow_redirects,
    )
    extra: dict[str, str] = {}
    for name, value in _normalise_headers(extra_headers):
        extra[name] = value
    result = session.request(method, url, body if method == "POST" else "", extra)
    header_text = "\n".join(f"{name}: {value}" for name, value in result["headers"])
    cookie_text = "; ".join(f"{item['name']}={item['value']}" for item in result["cookies"])
    scan_text = "\n".join([result["body"], header_text, cookie_text])
    result["flags"] = _find_flags(scan_text, flag_re)
    result["body_preview"] = result["body"][:200_000]
    result["body_truncated"] = len(result["body"]) > 200_000
    return result
