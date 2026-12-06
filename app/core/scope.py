"""Centralized ScopePolicy enforcing strict URL, host, port, path, and IP boundaries."""

from __future__ import annotations

import ipaddress
import re
import socket
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from urllib.parse import SplitResult, unquote, urlsplit, urlunsplit

from app.core.enums import ScopeMode
from app.core.exceptions import ScopeViolationError

IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address
DnsResolver = Callable[[str, int], list[str]]

DEFAULT_EXCLUDED_PATH_PREFIXES: tuple[str, ...] = (
    "/logout",
    "/signout",
    "/log-out",
    "/sign-out",
    "/delete",
    "/remove",
    "/destroy",
    "/purchase",
    "/checkout",
    "/payment",
    "/pay",
    "/upload",
    "/email-send",
    "/send-email",
    "/mailer",
)

# Cloud metadata endpoints and reserved metadata hostnames blocked in ALL modes.
_CLOUD_METADATA_IPS = frozenset(
    {
        ipaddress.ip_address("169.254.169.254"),
        ipaddress.ip_address("169.254.170.2"),
        ipaddress.ip_address("fd00:ec2::254"),
    }
)
_METADATA_HOSTNAMES = frozenset(
    {
        "metadata.google.internal",
        "metadata.goog",
        "metadata",
        "instance-data",
    }
)
_CGNAT_NETWORK = ipaddress.ip_network("100.64.0.0/10")
_VALID_HOSTNAME_RE = re.compile(
    r"^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)*"
    r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$"
)
_ODD_IP_RE = re.compile(r"^(?:0x[0-9a-f]+|[0-9]+)$", re.IGNORECASE)


def default_dns_resolver(host: str, port: int) -> list[str]:
    """Resolve host to a deduplicated list of IP address strings using system DNS."""
    try:
        # If host is already an IP literal, validate directly without DNS.
        ip_obj = ipaddress.ip_address(host)
        return [str(ip_obj)]
    except ValueError:
        pass

    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except OSError as exc:
        raise ScopeViolationError(f"DNS resolution failed for host {host!r}: {exc}") from exc

    resolved: list[str] = []
    for info in infos:
        addr = info[4][0]
        # Strip IPv6 scope IDs like %eth0 if present.
        clean_addr = addr.split("%", 1)[0]
        if clean_addr not in resolved:
            resolved.append(clean_addr)
    if not resolved:
        raise ScopeViolationError(f"No IP addresses resolved for host {host!r}.")
    return resolved


def _is_odd_or_ambiguous_ip(host: str) -> bool:
    """Detect obfuscated IP forms (decimal integer, hex, octal, or shorthand IPv4)."""
    if _ODD_IP_RE.match(host):
        return True
    parts = host.split(".")
    if len(parts) in (2, 3) and all(
        re.match(r"^(?:0x[0-9a-f]+|0[0-7]*|[0-9]+)$", p, re.IGNORECASE) for p in parts
    ):
        return True
    if len(parts) == 4 and all(
        re.match(r"^(?:0x[0-9a-f]+|[0-9]+)$", p, re.IGNORECASE) for p in parts
    ):
        for part in parts:
            if part.lower().startswith("0x"):
                return True
            if len(part) > 1 and part.startswith("0"):
                return True
    return False


def normalize_hostname(raw_host: str) -> str:
    """Normalize a hostname or IP literal and reject ambiguous encodings."""
    if not raw_host:
        raise ScopeViolationError("URL is missing a hostname.")
    if any(ch.isspace() or ord(ch) < 32 for ch in raw_host):
        raise ScopeViolationError("Hostname contains whitespace or control characters.")
    if "\\" in raw_host or "/" in raw_host or "@" in raw_host or "%" in raw_host:
        raise ScopeViolationError("Hostname contains forbidden characters.")

    stripped = raw_host.strip().rstrip(".")
    if stripped.startswith("[") and stripped.endswith("]"):
        stripped = stripped[1:-1]

    # Try strict IP literal parsing first (rejects octal/hex/decimal integer IP tricks).
    if _is_odd_or_ambiguous_ip(stripped):
        raise ScopeViolationError(f"Ambiguous or obfuscated IP literal rejected: {raw_host!r}")

    try:
        ip_obj = ipaddress.ip_address(stripped)
        return str(ip_obj)
    except ValueError:
        pass

    # IDNA normalization for DNS hostnames.
    try:
        ascii_host = stripped.encode("idna").decode("ascii").lower()
    except UnicodeError as exc:
        raise ScopeViolationError(f"Invalid internationalized hostname {raw_host!r}.") from exc

    if _is_odd_or_ambiguous_ip(ascii_host):
        raise ScopeViolationError(f"Ambiguous or obfuscated IP literal rejected: {raw_host!r}")

    if not _VALID_HOSTNAME_RE.match(ascii_host):
        raise ScopeViolationError(f"Malformed hostname rejected: {raw_host!r}")

    return ascii_host


def normalize_url(raw_url: str) -> tuple[str, str, int, str]:
    """Parse and normalize a URL into (normalized_url, host, port, path).

    Rejects unsupported schemes, userinfo (`user@host`), backslashes, control
    characters, missing hosts, and invalid ports.
    """
    if not isinstance(raw_url, str) or not raw_url.strip():
        raise ScopeViolationError("URL must be a non-empty string.")
    candidate = raw_url.strip()
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in candidate):
        raise ScopeViolationError("URL contains control characters.")
    if "\\" in candidate:
        raise ScopeViolationError("Backslashes are not permitted in URLs.")

    try:
        parsed: SplitResult = urlsplit(candidate)
    except ValueError as exc:
        raise ScopeViolationError(f"Malformed URL: {exc}") from exc

    scheme = parsed.scheme.lower()
    if scheme not in {"http", "https"}:
        raise ScopeViolationError(f"Unsupported URL scheme: {parsed.scheme!r}")

    if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
        raise ScopeViolationError("Embedded userinfo (`user@host`) is forbidden in target URLs.")

    if not parsed.hostname:
        raise ScopeViolationError("URL does not include a valid host.")

    try:
        explicit_port = parsed.port
    except ValueError as exc:
        raise ScopeViolationError(f"Invalid port in URL: {exc}") from exc

    port = explicit_port if explicit_port is not None else (443 if scheme == "https" else 80)
    if port < 1 or port > 65535:
        raise ScopeViolationError(f"Port out of range: {port}")

    host = normalize_hostname(parsed.hostname)

    # Normalize path and detect dot-segment tricks in decoded path.
    raw_path = parsed.path or "/"
    decoded_path = unquote(raw_path)
    if "\\" in decoded_path or "\x00" in decoded_path:
        raise ScopeViolationError("Forbidden characters in URL path.")

    # Collapse redundant slashes while preserving trailing slash intent.
    norm_path = re.sub(r"/{2,}", "/", raw_path)
    if not norm_path.startswith("/"):
        norm_path = "/" + norm_path

    # Build canonical netloc (omit default ports).
    host_display = f"[{host}]" if ":" in host else host
    is_default_port = (scheme == "http" and port == 80) or (scheme == "https" and port == 443)
    netloc = host_display if is_default_port else f"{host_display}:{port}"

    normalized = urlunsplit((scheme, netloc, norm_path, parsed.query, ""))
    return normalized, host, port, norm_path


@dataclass(frozen=True)
class ValidatedDestination:
    """Result of validating a URL against ScopePolicy."""

    normalized_url: str
    host: str
    port: int
    path: str
    resolved_ips: tuple[str, ...]


class ScopePolicy:
    """Immutable scope enforcement policy shared by crawler, active checks, and HTTP client."""

    def __init__(
        self,
        *,
        allowed_hosts: Iterable[str],
        allowed_ports: Iterable[int] | None = None,
        path_allowlist: Iterable[str] | None = None,
        path_denylist: Iterable[str] | None = None,
        include_default_exclusions: bool = True,
        allow_subdomains: bool = False,
        scope_mode: ScopeMode = ScopeMode.AUTHORIZED_REMOTE,
        local_lab_allowlist: Iterable[str] | None = None,
        dns_resolver: DnsResolver = default_dns_resolver,
    ) -> None:
        normalized_hosts = tuple(
            dict.fromkeys(normalize_hostname(h) for h in allowed_hosts if h and h.strip())
        )
        if not normalized_hosts:
            raise ScopeViolationError("ScopePolicy requires at least one allowed host.")

        self._allowed_hosts: tuple[str, ...] = normalized_hosts
        self._allowed_ports: frozenset[int] = (
            frozenset(int(p) for p in allowed_ports)
            if allowed_ports is not None
            else frozenset({80, 443})
        )
        self._path_allowlist: tuple[str, ...] = tuple(
            self._normalize_prefix(p) for p in (path_allowlist or ()) if p and p.strip()
        )
        self._include_default_exclusions = include_default_exclusions
        denylist = list(DEFAULT_EXCLUDED_PATH_PREFIXES if include_default_exclusions else ())
        if path_denylist:
            denylist.extend(path_denylist)
        self._path_denylist: tuple[str, ...] = tuple(
            dict.fromkeys(self._normalize_prefix(p) for p in denylist if p and p.strip())
        )
        self._default_denied_segments: frozenset[str] = (
            frozenset(p.strip("/") for p in DEFAULT_EXCLUDED_PATH_PREFIXES)
            if include_default_exclusions
            else frozenset()
        )
        self._allow_subdomains = bool(allow_subdomains)
        self._scope_mode = scope_mode
        self._local_lab_allowlist: frozenset[str] = frozenset(
            normalize_hostname(h) for h in (local_lab_allowlist or ("127.0.0.1", "localhost"))
            if h and h.strip()
        )
        self._dns_resolver = dns_resolver

    @staticmethod
    def _normalize_prefix(prefix: str) -> str:
        clean = prefix.strip()
        if not clean.startswith("/"):
            clean = "/" + clean
        return clean.lower()

    @classmethod
    def from_base_url(
        cls,
        base_url: str,
        *,
        scope_mode: ScopeMode = ScopeMode.AUTHORIZED_REMOTE,
        allow_subdomains: bool = False,
        path_allowlist: Iterable[str] | None = None,
        path_denylist: Iterable[str] | None = None,
        include_default_exclusions: bool = True,
        local_lab_allowlist: Iterable[str] | None = None,
        extra_ports: Iterable[int] | None = None,
        dns_resolver: DnsResolver = default_dns_resolver,
    ) -> ScopePolicy:
        """Create a ScopePolicy anchored to an authorized target base URL."""
        _, host, port, _ = normalize_url(base_url)
        ports = {port, 80, 443}
        if extra_ports:
            ports.update(int(p) for p in extra_ports)
        return cls(
            allowed_hosts=[host],
            allowed_ports=ports,
            path_allowlist=path_allowlist,
            path_denylist=path_denylist,
            include_default_exclusions=include_default_exclusions,
            allow_subdomains=allow_subdomains,
            scope_mode=scope_mode,
            local_lab_allowlist=local_lab_allowlist,
            dns_resolver=dns_resolver,
        )

    @property
    def scope_mode(self) -> ScopeMode:
        return self._scope_mode

    @property
    def allowed_hosts(self) -> tuple[str, ...]:
        return self._allowed_hosts

    @property
    def allowed_ports(self) -> frozenset[int]:
        return self._allowed_ports

    @property
    def path_allowlist(self) -> tuple[str, ...]:
        return self._path_allowlist

    @property
    def path_denylist(self) -> tuple[str, ...]:
        return self._path_denylist

    def to_dict(self) -> dict[str, object]:
        """Return JSON-serializable audit snapshot of this ScopePolicy."""
        return {
            "scope_mode": self._scope_mode.value,
            "allowed_hosts": list(self._allowed_hosts),
            "allowed_ports": sorted(self._allowed_ports),
            "allow_subdomains": self._allow_subdomains,
            "path_allowlist": list(self._path_allowlist),
            "path_denylist": list(self._path_denylist),
            "local_lab_allowlist": sorted(self._local_lab_allowlist),
        }

    def _is_host_allowed(self, host: str) -> bool:
        if host in self._allowed_hosts:
            return True
        if self._allow_subdomains:
            for allowed in self._allowed_hosts:
                # Never allow subdomain matching against IP literals.
                try:
                    ipaddress.ip_address(allowed)
                    continue
                except ValueError:
                    pass
                if host.endswith(f".{allowed}"):
                    return True
        return False

    def _is_path_allowed(self, path: str) -> bool:
        lower_path = unquote(path).lower()
        segments = {seg for seg in lower_path.split("/") if seg}
        if segments.intersection(self._default_denied_segments):
            return False
        for denied in self._path_denylist:
            if lower_path == denied or lower_path.startswith(denied.rstrip("/") + "/"):
                return False
        if self._path_allowlist:
            return any(
                lower_path == allowed or lower_path.startswith(allowed.rstrip("/") + "/")
                for allowed in self._path_allowlist
            )
        return True

    def _validate_ip(self, host: str, ip_str: str) -> None:
        try:
            ip_obj: IPAddress = ipaddress.ip_address(ip_str)
        except ValueError as exc:
            raise ScopeViolationError(f"Invalid resolved IP {ip_str!r} for {host!r}.") from exc

        # Unwrap IPv4-mapped IPv6 addresses (e.g., ::ffff:127.0.0.1) so they cannot bypass checks.
        if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
            ip_obj = ip_obj.ipv4_mapped

        # Cloud metadata IPs are unconditionally blocked in all modes.
        if ip_obj in _CLOUD_METADATA_IPS:
            raise ScopeViolationError(
                f"Destination IP {ip_obj} is a restricted cloud metadata address."
            )

        is_non_public = (
            ip_obj.is_loopback
            or ip_obj.is_private
            or ip_obj.is_link_local
            or ip_obj.is_multicast
            or ip_obj.is_reserved
            or ip_obj.is_unspecified
            or (isinstance(ip_obj, ipaddress.IPv4Address) and ip_obj in _CGNAT_NETWORK)
        )

        if self._scope_mode == ScopeMode.AUTHORIZED_REMOTE:
            if is_non_public:
                raise ScopeViolationError(
                    f"Non-public IP address {ip_obj} (resolved from {host!r}) "
                    "is blocked in Authorized Remote Mode."
                )
            return

        # LOCAL_LAB mode: non-public/loopback IPs are ONLY permitted if host and IP are
        # explicitly allowed by local_lab_allowlist AND the target host allowlist.
        if is_non_public:
            if ip_obj.is_multicast or ip_obj.is_unspecified:
                raise ScopeViolationError(f"Multicast/unspecified IP {ip_obj} is blocked.")
            if host not in self._local_lab_allowlist and str(ip_obj) not in self._local_lab_allowlist:
                raise ScopeViolationError(
                    f"Local address {ip_obj} (host {host!r}) is not in LOCAL_LAB_ALLOWLIST."
                )

    def validate_url(self, raw_url: str, *, resolve_dns: bool = True) -> ValidatedDestination:
        """Validate a URL against host, port, path, metadata, and resolved IP policies."""
        normalized_url, host, port, path = normalize_url(raw_url)

        if host in _METADATA_HOSTNAMES:
            raise ScopeViolationError(f"Cloud metadata hostname {host!r} is forbidden.")

        if not self._is_host_allowed(host):
            raise ScopeViolationError(
                f"Host {host!r} is outside approved scope {self._allowed_hosts}."
            )

        if port not in self._allowed_ports:
            raise ScopeViolationError(
                f"Port {port} is outside approved ports {sorted(self._allowed_ports)}."
            )

        if not self._is_path_allowed(path):
            raise ScopeViolationError(f"Path {path!r} is excluded by scope path policy.")

        # Always validate IP literals immediately even when resolve_dns=False.
        try:
            ip_literal = ipaddress.ip_address(host)
            self._validate_ip(host, str(ip_literal))
        except ValueError:
            if self._scope_mode == ScopeMode.AUTHORIZED_REMOTE and host.endswith(
                (".local", ".internal", ".localhost")
            ):
                raise ScopeViolationError(
                    f"Internal hostname {host!r} is blocked in Authorized Remote Mode."
                ) from None

        resolved_ips: tuple[str, ...] = ()
        if resolve_dns:
            ips = self._dns_resolver(host, port)
            for ip_str in ips:
                self._validate_ip(host, ip_str)
            resolved_ips = tuple(ips)

        return ValidatedDestination(
            normalized_url=normalized_url,
            host=host,
            port=port,
            path=path,
            resolved_ips=resolved_ips,
        )

    def is_url_in_scope(self, raw_url: str, *, resolve_dns: bool = False) -> bool:
        """Boolean convenience helper returning False on any scope violation."""
        try:
            self.validate_url(raw_url, resolve_dns=resolve_dns)
            return True
        except ScopeViolationError:
            return False
