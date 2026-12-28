from __future__ import annotations

import json
import socket
import time
from dataclasses import dataclass, field

import requests

from core.config import RemoteConfigManager, get_app_data_dir

EXCLUDED_COUNTRY_NAMES = {"catchall anycast"}
CACHE_MAX_AGE_SECONDS = 6 * 3600


@dataclass
class VpnProtocol:
    name: str
    host: str
    port: int


@dataclass
class VpnServerNode:
    hostname: str
    port: int
    quarantined: bool = False
    protocols: list[VpnProtocol] = field(default_factory=list)


@dataclass
class VpnCity:
    name: str
    code: str
    servers: list[VpnServerNode] = field(default_factory=list)


@dataclass
class VpnCountry:
    name: str
    code: str
    cities: list[VpnCity] = field(default_factory=list)


@dataclass
class ProxyCandidate:
    host: str
    port: int
    country_code: str
    country_name: str
    city_code: str
    city_name: str


def default_connect_target(server: VpnServerNode) -> tuple[str, int] | None:
    for proto in server.protocols:
        if proto.name == "connect":
            host = proto.host.strip() or server.hostname.strip()
            port = proto.port if proto.port else server.port
            if host and 1 <= port <= 65535:
                return host, port
    if not server.protocols and server.hostname.strip() and 1 <= server.port <= 65535:
        return server.hostname.strip(), server.port
    return None


def candidates_for_country(countries: list[VpnCountry], country_code: str) -> list[ProxyCandidate]:
    out: list[ProxyCandidate] = []
    cc = country_code.upper()
    for country in countries:
        if country.code != cc:
            continue
        for city in country.cities:
            for srv in city.servers:
                if srv.quarantined:
                    continue
                target = default_connect_target(srv)
                if not target:
                    continue
                out.append(
                    ProxyCandidate(
                        host=target[0],
                        port=target[1],
                        country_code=country.code,
                        country_name=country.name,
                        city_code=city.code,
                        city_name=city.name,
                    )
                )
    return out


def candidates_for_city(
    countries: list[VpnCountry], country_code: str, city_code: str
) -> list[ProxyCandidate]:
    cc = country_code.upper()
    city_c = city_code.upper()
    return [
        c
        for c in candidates_for_country(countries, cc)
        if not city_c or c.city_code == city_c
    ]


def tcp_ping_ms(host: str, port: int, timeout: float = 2.0) -> int | None:
    start = time.perf_counter()
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return max(1, int((time.perf_counter() - start) * 1000))
    except OSError:
        return None


class ServerListClient:
    def __init__(self, remote_config: RemoteConfigManager) -> None:
        self.remote_config = remote_config
        self._cache_file = get_app_data_dir() / "vpn_serverlist_cache.json"

    def has_fresh_cache(self) -> bool:
        if not self._cache_file.is_file():
            return False
        age = time.time() - self._cache_file.stat().st_mtime
        return 0 <= age < CACHE_MAX_AGE_SECONDS

    def load_cached(self) -> list[VpnCountry]:
        if not self._cache_file.is_file():
            return []
        try:
            raw = self._cache_file.read_text(encoding="utf-8")
            return self._parse(raw)
        except Exception:
            return []

    def fetch_countries(self) -> list[VpnCountry]:
        url = self.remote_config.current.endpoints.server_list
        headers = dict(self.remote_config.current.control_plane_headers)
        resp = requests.get(url, headers=headers, timeout=20)
        if not resp.ok:
            raise RuntimeError(f"Failed to fetch server list: HTTP {resp.status_code}")
        raw = resp.text
        countries = self._parse(raw)
        if not countries:
            raise RuntimeError("Server directory returned no locations.")
        tmp = self._cache_file.with_suffix(".tmp")
        tmp.write_text(raw, encoding="utf-8")
        tmp.replace(self._cache_file)
        return countries

    @staticmethod
    def _parse(raw_json: str) -> list[VpnCountry]:
        if not raw_json.strip():
            return []
        body = json.loads(raw_json)
        records = body.get("data") or []
        by_code: dict[str, VpnCountry] = {}

        for rec in records:
            cj = rec.get("country") if isinstance(rec, dict) else None
            if not isinstance(cj, dict):
                cj = rec
            if not isinstance(cj, dict):
                continue
            code = str(cj.get("code") or "").strip().upper()
            name = str(cj.get("name") or "").strip() or code
            if not code or name.lower() in EXCLUDED_COUNTRY_NAMES:
                continue

            cities: list[VpnCity] = []
            for city_j in cj.get("cities") or []:
                c_code = str(city_j.get("code") or "").strip().upper()
                c_name = str(city_j.get("name") or "").strip() or c_code
                servers: list[VpnServerNode] = []
                for s_j in city_j.get("servers") or []:
                    protos = [
                        VpnProtocol(
                            name=str(p.get("name") or ""),
                            host=str(p.get("host") or ""),
                            port=int(p.get("port") or 0),
                        )
                        for p in (s_j.get("protocols") or [])
                    ]
                    servers.append(
                        VpnServerNode(
                            hostname=str(s_j.get("hostname") or ""),
                            port=int(s_j.get("port") or 0),
                            quarantined=bool(s_j.get("quarantined", False)),
                            protocols=protos,
                        )
                    )
                if servers:
                    cities.append(VpnCity(name=c_name, code=c_code, servers=servers))

            if not cities:
                continue

            existing = by_code.get(code)
            if existing is None:
                by_code[code] = VpnCountry(name=name, code=code, cities=cities)
            else:
                city_map = {c.code: c for c in existing.cities}
                for c in cities:
                    if c.code not in city_map:
                        existing.cities.append(c)
                        city_map[c.code] = c
                    else:
                        city_map[c.code].servers.extend(c.servers)

        return sorted(by_code.values(), key=lambda c: c.name.lower())


def fallback_candidates(
    countries: list[VpnCountry], country_code: str, city_code: str = "", limit: int = 8
) -> list[ProxyCandidate]:
    """Ordered connect attempts: chosen city, chosen country, then others.

    Mozilla's list now has roughly one server per country, so a single dead
    endpoint must not end the connect attempt (the v1.1.0 behaviour).
    """
    ordered: list[ProxyCandidate] = []
    seen: set[tuple[str, int]] = set()

    def add(cands: list[ProxyCandidate]) -> None:
        for c in cands:
            key = (c.host, c.port)
            if key not in seen:
                seen.add(key)
                ordered.append(c)

    add(candidates_for_city(countries, country_code, city_code))
    add(candidates_for_country(countries, country_code))
    for country in countries:
        if country.code != country_code.upper():
            add(candidates_for_country(countries, country.code))
    return ordered[:limit]
