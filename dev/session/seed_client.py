"""Public API client for the disposable development session."""

import base64
import json
from pathlib import Path
import secrets
import urllib.error
import urllib.parse
import urllib.request


class APIError(RuntimeError):
    def __init__(self, method, path, status):
        super().__init__(f"{method} {urllib.parse.urlsplit(path).path}: HTTP {status}")


class NoRedirects(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class Client:
    def __init__(self, config):
        self.origin = config["public_url"].rstrip("/")
        self.token = None
        self.password_min_length = config["password_min_length"]
        self.password_max_length = config["password_max_length"]
        self.opener = urllib.request.build_opener(NoRedirects(), urllib.request.ProxyHandler({}))

    def api(self, path, method="GET", body=None, token=None, *, headers=None):
        url = urllib.parse.urljoin(self.origin, "/api/v1" + path)
        target, origin = urllib.parse.urlsplit(url), urllib.parse.urlsplit(self.origin)
        if (target.scheme, target.netloc) != (origin.scheme, origin.netloc):
            raise RuntimeError("Unexpected demo API destination")
        credential = self.token if token is None else token
        if not credential:
            raise RuntimeError("The demo API client is not authenticated")
        headers = {**(headers or {}), "Authorization": "Bearer " + credential}
        if body is not None:
            headers["Content-Type"] = "application/json"
            body = json.dumps(body).encode()
        request = urllib.request.Request(url, data=body, headers=headers, method=method)
        try:
            with self.opener.open(request, timeout=30) as response:
                payload = response.read()
        except urllib.error.HTTPError as error:
            raise APIError(method, target.path, error.code) from None
        return json.loads(payload) if payload else None

    def page(self, path):
        items = []
        while True:
            page = self.api(f"{path}?limit=100&offset={len(items)}")
            items.extend(page["items"])
            if len(items) >= page["total"]:
                return items
            if not page["items"]:
                raise RuntimeError("An API catalog ended before its reported total")

    def new_password(self):
        length = min(self.password_max_length, max(32, self.password_min_length))
        return secrets.token_urlsafe(length)[:length]

    def authenticate(self, config):
        client_id = "izena-machine-00000000-0000-4000-8000-000000000001"
        secret = Path(config["bootstrap_service_account_secret_file"]).read_text().rstrip("\r\n")
        credentials = urllib.parse.quote_plus(client_id) + ":" + urllib.parse.quote_plus(secret)
        basic = base64.b64encode(credentials.encode()).decode()
        request = urllib.request.Request(
            self.origin + "/token", method="POST",
            headers={"Authorization": "Basic " + basic,
                     "Content-Type": "application/x-www-form-urlencoded"},
            data=urllib.parse.urlencode({"grant_type": "client_credentials", "scope": "openid"}).encode(),
        )
        try:
            with self.opener.open(request, timeout=30) as response:
                self.token = json.load(response)["access_token"]
        except urllib.error.HTTPError as error:
            raise APIError("POST", "/token", error.code) from None


def catalog(client, path, key):
    return {value[key]: value for value in client.page(path)}


def cursor_items(client, path):
    cursor = None
    seen = set()
    while True:
        query = "?" + urllib.parse.urlencode({"cursor": cursor}) if cursor else ""
        page = client.api(path + query)
        yield from page["items"]
        cursor = page.get("next_cursor")
        if not cursor:
            return
        if cursor in seen:
            raise RuntimeError("API catalog repeated a page cursor")
        seen.add(cursor)


def ensure_environment(client, environments, name):
    if name not in environments:
        environments[name] = client.api("/environments", "POST", {"name": name})
    return environments[name]
