"""HTTP honeypot handler — captures scanner requests and credential submissions."""

from __future__ import annotations

import asyncio
import base64
import logging

from honeypot.logging.session_logger import SessionLogger, finalize_and_schedule
from honeypot.network.config import READ_TIMEOUT, SESSION_LOG_PATH, get_active_persona
from honeypot.network.line_reader import LineTooLong, cut_line, read_line
from honeypot.network.protocol_session import ProtocolSession

logger = logging.getLogger(__name__)

_APACHE_DEFAULT = """\
<!DOCTYPE html>
<html><head><title>Apache2 Ubuntu Default Page: It works</title></head>
<body>
<div style="width:640px;margin:0 auto">
<h1>Apache2 Ubuntu Default Page</h1>
<p>It works!</p>
<p>The Apache2 server is running. If you can read this page, the site is
running normally. Further configuration is required.</p>
</div>
</body></html>"""

_WP_LOGIN = """\
<!DOCTYPE html>
<html lang="en-US">
<head>
<meta charset="UTF-8"/>
<title>Log In &#8212; WordPress</title>
</head>
<body class="login wp-core-ui">
<div id="login">
<h1><a href="https://wordpress.org/">Powered by WordPress</a></h1>
<form name="loginform" id="loginform" action="/wp-login.php" method="post">
<p><label for="user_login">Username or Email Address<br/>
<input type="text" name="log" id="user_login" class="input" size="20"/></label></p>
<p><label for="user_pass">Password<br/>
<input type="password" name="pwd" id="user_pass" class="input" size="20"/></label></p>
<p class="submit">
<input type="submit" name="wp-submit" id="wp-submit" class="button button-primary button-large" value="Log In"/>
</p>
<input type="hidden" name="redirect_to" value="/wp-admin/"/>
<input type="hidden" name="testcookie" value="1"/>
</form>
<p id="nav"><a href="/wp-login.php?action=lostpassword">Lost your password?</a></p>
</div>
</body></html>"""

_WP_HOME = """\
<!DOCTYPE html>
<html lang="en-US">
<head>
<meta charset="UTF-8"/>
<title>WordPress &#8211; Just another WordPress site</title>
<meta name="generator" content="WordPress 6.4.3"/>
</head>
<body class="home blog">
<header id="masthead">
<div class="site-branding">
<p class="site-title"><a href="/">WordPress</a></p>
<p class="site-description">Just another WordPress site</p>
</div>
</header>
<main id="primary">
<p>Welcome to WordPress. This is your first post. Edit or delete it, then start writing!</p>
</main>
</body></html>"""

_PHPMYADMIN = """\
<!DOCTYPE html>
<html><head><title>phpMyAdmin 5.2.1</title>
<meta name="robots" content="noindex,nofollow"/>
</head>
<body>
<div id="pma_navigation">
<form method="post" action="index.php" name="login_form" id="login_form">
<fieldset id="fieldset_userpass">
<legend>phpMyAdmin 5.2.1</legend>
<table>
<tr><td><label for="input_username">Username:</label></td>
<td><input type="text" name="pma_username" id="input_username" value="" size="24" autocomplete="username"/></td></tr>
<tr><td><label for="input_password">Password:</label></td>
<td><input type="password" name="pma_password" id="input_password" value="" size="24" autocomplete="current-password"/></td></tr>
</table>
</fieldset>
<fieldset id="fieldset_userpass_footer">
<input value="Go" type="submit" id="input_go"/>
<input type="hidden" name="server" value="1"/>
<input type="hidden" name="target" value="index.php"/>
</fieldset>
</form>
</div>
</body></html>"""

# nginx and Apache ship structurally different default error pages, not
# just a different Server header -- serving one server's page body next to
# the other's Server header (or the same body regardless of which server is
# "running") is exactly the kind of banner/body mismatch fingerprinting
# tools like whatweb check for. Each variant here matches its real
# counterpart's actual markup, not just a swapped-out name in one template.
_NGINX_FORBIDDEN = """\
<!DOCTYPE html>
<html><head><title>403 Forbidden</title></head>
<body>
<center><h1>403 Forbidden</h1></center>
<hr><center>nginx/1.18.0 (Ubuntu)</center>
</body></html>"""

_NGINX_NOT_FOUND = """\
<!DOCTYPE html>
<html><head><title>404 Not Found</title></head>
<body>
<center><h1>404 Not Found</h1></center>
<hr><center>nginx/1.18.0</center>
</body></html>"""

# BusyBox's own httpd applet ships a genuinely different, much barer error
# page than either nginx or Apache -- no <hr>/<address> server signature
# line, no centered layout. Serving Apache's or nginx's page (or an
# Apache/nginx Server header) from a "DLink-Router" persona is exactly the
# same kind of tell those two mismatches were fixed for.
_BUSYBOX_FORBIDDEN = """\
<head><title>403 Forbidden</title></head>
<body>
<h1>Forbidden</h1>
</body>"""

_BUSYBOX_NOT_FOUND = """\
<head><title>404 Not Found</title></head>
<body>
<h1>Not Found</h1>
The requested URL was not found on this server.
</body>"""

_ROUTER_LOGIN = """\
<html><head><title>D-Link Router</title></head>
<body bgcolor="#FFFFFF">
<form method="post" action="/login.cgi">
<table>
<tr><td>Login:</td><td><input type="text" name="username"/></td></tr>
<tr><td>Password:</td><td><input type="password" name="password"/></td></tr>
<tr><td colspan="2"><input type="submit" value="Login"/></td></tr>
</table>
</form>
</body></html>"""


_SERVER_HEADERS = {
    "nginx": "nginx/1.18.0 (Ubuntu)",
    "busybox": "BusyBox httpd",
    "apache": "Apache/2.4.54 (Debian)",
}


def _server_kind(persona) -> str:
    """Return this persona's explicit http_server_type -- a deliberate
    operator choice (schema-validated to one of "nginx"/"apache"/"busybox"/
    "none" at save time by PersonaConfigInput, see classifier/storage/models.py),
    not inferred from running_processes. Decoupling the two means the HTTP
    handler can never mismatch a persona's claimed identity with a fake page
    it never said it runs (the original bug: busybox_router defaulting to
    Apache and serving an "Apache2 Ubuntu Default Page" from a DLink-Router
    persona), and a persona can never be *saved* into a broken state either
    -- there's no free-text spelling to get wrong.
    """
    if persona.http_server_type == "none":
        raise ValueError(
            f"Persona {persona.persona_id!r} has http_server_type='none' -- "
            "HTTP requests to it are rejected by design."
        )
    if persona.http_server_type not in _SERVER_HEADERS:
        raise ValueError(
            f"Persona {persona.persona_id!r} has an unsupported http_server_type"
        )
    return persona.http_server_type


def _apache_forbidden(hostname: str) -> bytes:
    return (
        "<!DOCTYPE HTML PUBLIC \"-//IETF//DTD HTML 2.0//EN\">\n"
        "<html><head>\n"
        "<title>403 Forbidden</title>\n"
        "</head><body>\n"
        "<h1>Forbidden</h1>\n"
        "<p>You don't have permission to access this resource.</p>\n"
        "<hr>\n"
        f"<address>Apache/2.4.54 (Debian) Server at {hostname} Port 80</address>\n"
        "</body></html>"
    ).encode()


def _apache_not_found(hostname: str) -> bytes:
    return (
        "<!DOCTYPE HTML PUBLIC \"-//IETF//DTD HTML 2.0//EN\">\n"
        "<html><head>\n"
        "<title>404 Not Found</title>\n"
        "</head><body>\n"
        "<h1>Not Found</h1>\n"
        "<p>The requested URL was not found on this server.</p>\n"
        "<hr>\n"
        f"<address>Apache/2.4.54 (Debian) Server at {hostname} Port 80</address>\n"
        "</body></html>"
    ).encode()


# A real server rejects a method it doesn't support (405) or an HTTP/1.1
# request missing Host (400, required by RFC 7230 §5.4) instead of serving
# the same page it would for GET -- treating every verb as GET is a tell any
# careful scanner (or a batch of curl -X OPTIONS/TRACE/PUT/...) would notice.
_ALLOWED_METHODS = ("GET", "HEAD", "POST", "OPTIONS")
_SUPPORTED_HTTP_VERSIONS = ("HTTP/1.0", "HTTP/1.1")


def _apache_error(code: str, message: str, description: str, hostname: str) -> bytes:
    return (
        "<!DOCTYPE HTML PUBLIC \"-//IETF//DTD HTML 2.0//EN\">\n"
        "<html><head>\n"
        f"<title>{code} {message}</title>\n"
        "</head><body>\n"
        f"<h1>{message}</h1>\n"
        f"<p>{description}</p>\n"
        "<hr>\n"
        f"<address>Apache/2.4.54 (Debian) Server at {hostname} Port 80</address>\n"
        "</body></html>"
    ).encode()


def _nginx_error(code: str, message: str) -> bytes:
    return (
        f"<!DOCTYPE html>\n<html><head><title>{code} {message}</title></head>\n"
        "<body>\n"
        f"<center><h1>{code} {message}</h1></center>\n"
        "<hr><center>nginx/1.18.0 (Ubuntu)</center>\n"
        "</body></html>"
    ).encode()


def _busybox_error(code: str, message: str) -> bytes:
    return (
        f"<head><title>{code} {message}</title></head>\n"
        "<body>\n"
        f"<h1>{message}</h1>\n"
        "</body>"
    ).encode()


def _bad_request_body(server_kind: str, hostname: str) -> bytes:
    message = "Bad Request"
    if server_kind == "nginx":
        return _nginx_error("400", message)
    if server_kind == "busybox":
        return _busybox_error("400", message)
    return _apache_error(
        "400", message,
        "Your browser sent a request that this server could not understand.",
        hostname,
    )


def _method_not_allowed_body(server_kind: str, hostname: str) -> bytes:
    message = "Method Not Allowed"
    if server_kind == "nginx":
        return _nginx_error("405", message)
    if server_kind == "busybox":
        return _busybox_error("405", message)
    return _apache_error(
        "405", message,
        "The requested method is not allowed for this URL.",
        hostname,
    )

_ROBOTS_TXT = "User-agent: *\nDisallow: /wp-admin/\nDisallow: /admin/\n"

# A minimal, structurally valid 16x16 32bpp ICO -- scanners and browsers
# alike request /favicon.ico on nearly every visit; a 404 there (while every
# other real server on the internet returns 200) is a small but free tell.
_FAVICON_ICO = base64.b64decode(
    "AAABAAEAEBAAAAEAIABoBAAAFgAAACgAAAAQAAAAIAAAAAEAIAAAAAAAQAQAAAAA"
    "AAAAAAAAAAAAAAAAAAAAAAAzLB//Mywf/zMsH/8zLB//Mywf/zMsH/8zLB//Mywf"
    "/zMsH/8zLB//Mywf/zMsH/8zLB//Mywf/zMsH/8zLB//Mywf/zMsH/8zLB//Mywf"
    "/zMsH/8zLB//Mywf/zMsH/8zLB//Mywf/zMsH/8zLB//Mywf/zMsH/8zLB//Mywf"
    "/zMsH/8zLB//Mywf/zMsH/8zLB//Mywf/zMsH/8zLB//Mywf/zMsH/8zLB//Mywf"
    "/zMsH/8zLB//Mywf/zMsH/8zLB//Mywf/zMsH/8zLB//Mywf/zMsH/8zLB//Mywf"
    "/zMsH/8zLB//Mywf/zMsH/8zLB//Mywf/zMsH/8zLB//Mywf/zMsH/8zLB//Mywf"
    "/zMsH/8zLB//Mywf/zMsH/8zLB//Mywf/zMsH/8zLB//Mywf/zMsH/8zLB//Mywf"
    "/zMsH/8zLB//Mywf/zMsH/8zLB//Mywf/zMsH/8zLB//Mywf/zMsH/8zLB//Mywf"
    "/zMsH/8zLB//Mywf/zMsH/8zLB//Mywf/zMsH/8zLB//Mywf/zMsH/8zLB//Mywf"
    "/zMsH/8zLB//Mywf/zMsH/8zLB//Mywf/zMsH/8zLB//Mywf/zMsH/8zLB//Mywf"
    "/zMsH/8zLB//Mywf/zMsH/8zLB//Mywf/zMsH/8zLB//Mywf/zMsH/8zLB//Mywf"
    "/zMsH/8zLB//Mywf/zMsH/8zLB//Mywf/zMsH/8zLB//Mywf/zMsH/8zLB//Mywf"
    "/zMsH/8zLB//Mywf/zMsH/8zLB//Mywf/zMsH/8zLB//Mywf/zMsH/8zLB//Mywf"
    "/zMsH/8zLB//Mywf/zMsH/8zLB//Mywf/zMsH/8zLB//Mywf/zMsH/8zLB//Mywf"
    "/zMsH/8zLB//Mywf/zMsH/8zLB//Mywf/zMsH/8zLB//Mywf/zMsH/8zLB//Mywf"
    "/zMsH/8zLB//AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
    "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=="
)


class HttpHandler:
    """Handle one HTTP connection, log the request, return a convincing fake page."""

    def __init__(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        session_logger: SessionLogger | None = None,
    ):
        self.reader = reader
        self.writer = writer
        self.peer = writer.get_extra_info("peername")
        self.session = ProtocolSession(self.peer, "http", get_active_persona())
        self.session_logger = session_logger or SessionLogger(SESSION_LOG_PATH)

    async def handle(self) -> None:
        """Read one HTTP request, log it, and respond with a fake page."""
        end_reason = "disconnect"
        try:
            raw = await asyncio.wait_for(self._read_headers(), timeout=READ_TIMEOUT)
            if not raw:
                return

            text = raw.decode(errors="ignore")
            lines = text.replace("\r\n", "\n").split("\n")
            request_line = lines[0] if lines else ""

            if request_line:
                self.session.log_command(request_line)

            header_map: dict[str, str] = {}
            host_header_count = 0
            for line in lines[1:]:
                if ":" in line:
                    key, _, val = line.partition(":")
                    key_lower = key.strip().lower()
                    if key_lower == "host":
                        # A dict entry can only ever show the last of several
                        # same-named headers -- track occurrences separately
                        # so a duplicate Host (a request-smuggling vector,
                        # RFC 7230 §5.4 requires rejecting it) isn't silently
                        # collapsed into what looks like exactly one valid
                        # Host header.
                        host_header_count += 1
                    header_map[key_lower] = val.strip()
                    # Capture headers that reveal attacker tools and identity
                    if key_lower in ("user-agent", "x-forwarded-for", "authorization"):
                        self.session.log_command(line.strip())

            parts = request_line.split(" ", 2)
            # Method is a case-sensitive token (RFC 7230 §3.1.1) -- real
            # Apache doesn't normalize "get" to "GET", so uppercasing here
            # would make every lowercase-verb probe look like a normal
            # request instead of reaching the unsupported-method response.
            method = parts[0] if parts else "GET"
            path = parts[1] if len(parts) > 1 else "/"
            http_version = parts[2].strip() if len(parts) > 2 else "HTTP/1.1"

            if method == "POST":
                body = await asyncio.wait_for(
                    self._read_body(header_map),
                    timeout=10,
                )
                if body:
                    body_str = body.decode(errors="ignore")[:1024]
                    if body_str.strip():
                        self.session.log_command(f"POST {path}: {body_str}")

            response = self._build_response(method, path, http_version, host_header_count)
            self.writer.write(response)
            await self.writer.drain()
            end_reason = "disconnect"

        except asyncio.TimeoutError:
            end_reason = "timeout"
        except asyncio.CancelledError:
            end_reason = "shutdown"
        except LineTooLong as exc:
            # The request line and headers before the long one, then its start
            *earlier, start = exc.head.decode(errors="ignore").split("\n")
            if earlier:
                self.session.log_command(earlier[0].strip())
            self.session.log_command(cut_line(start))
            logger.info(
                "Session %s ended: it reached the 64 KB limit for one line.",
                self.session.session_id,
            )
            end_reason = "limit"
        except Exception:
            logger.exception("HTTP handler error from %s", self.peer)
            end_reason = "error"
        finally:
            try:
                self.writer.close()
                await self.writer.wait_closed()
            except Exception:
                pass
            self.session.finalize(end_reason)
            finalize_and_schedule(self.session_logger, self.session, "HTTP", logger)

    async def _read_headers(self) -> bytes:
        data = b""
        while len(data) < 16384:
            try:
                line = await read_line(self.reader)
            except LineTooLong as exc:
                raise LineTooLong(data + exc.head) from None
            if not line:
                break
            data += line
            if line in (b"\r\n", b"\n"):
                break
        return data

    async def _read_body(self, header_map: dict[str, str]) -> bytes:
        try:
            content_length = int(header_map.get("content-length", "0"))
        except (ValueError, TypeError):
            content_length = 0
        if content_length <= 0:
            return b""
        # A single reader.read(n) call may return fewer than n bytes if the
        # body arrives split across TCP segments (e.g. credentials in a
        # slow/chunked POST) -- it returns whatever's buffered at that
        # instant rather than waiting for the rest. readexactly() blocks
        # until the full declared length has arrived (or EOF); a client
        # that closes early having sent less than it declared still gets
        # its partial body captured via IncompleteReadError.partial instead
        # of losing everything.
        try:
            return await self.reader.readexactly(min(content_length, 65536))
        except asyncio.IncompleteReadError as exc:
            return exc.partial

    def _build_response(self, method: str, path: str, http_version: str, host_header_count: int) -> bytes:
        persona = self.session.persona
        server_kind = _server_kind(persona)
        server_header = _SERVER_HEADERS[server_kind]
        allow_header = ""

        # An exact, case-sensitive match -- "HTTP/1.1 extra" or "http/1.1"
        # must not be treated as HTTP/1.1 (or any supported version), or a
        # malformed version token becomes a way to dodge the Host check
        # below and get an ordinary response instead of a rejection.
        malformed_request = (
            http_version not in _SUPPORTED_HTTP_VERSIONS
            or host_header_count > 1
            or (http_version == "HTTP/1.1" and host_header_count == 0)
        )

        if malformed_request:
            status = "400 Bad Request"
            content_type = "text/html; charset=UTF-8"
            body_bytes = _bad_request_body(server_kind, persona.hostname)
        elif method == "OPTIONS":
            status = "200 OK"
            content_type = "text/html; charset=UTF-8"
            body_bytes = b""
            allow_header = f"Allow: {', '.join(_ALLOWED_METHODS)}\r\n"
        elif method not in _ALLOWED_METHODS:
            status = "405 Method Not Allowed"
            content_type = "text/html; charset=UTF-8"
            body_bytes = _method_not_allowed_body(server_kind, persona.hostname)
            allow_header = f"Allow: {', '.join(_ALLOWED_METHODS)}\r\n"
        else:
            status, content_type, body_bytes = self._pick_body(persona, path, server_kind)

        headers = (
            f"HTTP/1.1 {status}\r\n"
            f"Server: {server_header}\r\n"
            f"Content-Type: {content_type}\r\n"
            f"Content-Length: {len(body_bytes)}\r\n"
            f"{allow_header}"
            f"Connection: close\r\n"
            f"\r\n"
        )
        # A HEAD response reports the same Content-Length a GET would return
        # but never sends the body itself -- sending one anyway is a
        # protocol-level tell real servers don't make.
        if method == "HEAD":
            return headers.encode()
        return headers.encode() + body_bytes

    def _pick_body(self, persona, path: str, server_kind: str) -> tuple[str, str, bytes]:
        p = path.lower().split("?")[0].rstrip("/") or "/"

        if p == "/favicon.ico":
            return "200 OK", "image/x-icon", _FAVICON_ICO

        if p == "/robots.txt":
            return "200 OK", "text/plain; charset=UTF-8", _ROBOTS_TXT.encode()

        # Sensitive probe paths — 403 to confirm existence without exposing content
        if any(x in p for x in ("/.env", "/wp-config", "/.git", "/config.php", "/.htaccess")):
            if server_kind == "nginx":
                forbidden_body = _NGINX_FORBIDDEN.encode()
            elif server_kind == "busybox":
                forbidden_body = _BUSYBOX_FORBIDDEN.encode()
            else:
                forbidden_body = _apache_forbidden(persona.hostname)
            return "403 Forbidden", "text/html; charset=UTF-8", forbidden_body

        # WordPress credential capture paths
        if any(x in p for x in ("/wp-login", "/wp-admin", "/wp-content", "/wp-includes")):
            return "200 OK", "text/html; charset=UTF-8", _WP_LOGIN.encode()

        # phpMyAdmin credential capture paths
        if any(x in p for x in ("/phpmyadmin", "/pma", "/mysqladmin", "/dbadmin", "/myadmin")):
            return "200 OK", "text/html; charset=UTF-8", _PHPMYADMIN.encode()

        # Root and index variants
        if p in ("/", "/index.html", "/index.php"):
            if server_kind == "nginx":
                return "200 OK", "text/html; charset=UTF-8", _WP_HOME.encode()
            if server_kind == "busybox":
                return "200 OK", "text/html; charset=UTF-8", _ROUTER_LOGIN.encode()
            if persona.persona_id == "centos_database":
                return "200 OK", "text/html; charset=UTF-8", _PHPMYADMIN.encode()
            return "200 OK", "text/html; charset=UTF-8", _APACHE_DEFAULT.encode()

        if server_kind == "nginx":
            not_found_body = _NGINX_NOT_FOUND.encode()
        elif server_kind == "busybox":
            not_found_body = _BUSYBOX_NOT_FOUND.encode()
        else:
            not_found_body = _apache_not_found(persona.hostname)
        return "404 Not Found", "text/html; charset=UTF-8", not_found_body
