import os
import json
import logging
import signal
import sys
import ipaddress
import threading
import time
import requests
import urllib.parse
from flask import Flask, request, Response
import urllib3

from config import env_int, env_port
from petkit_device import PetkitDeviceManager

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

PETKIT_HOST = os.getenv('PETKIT_HOST') or 'api.eu-pet.com'
PETKIT_DOH_URL = os.getenv('PETKIT_DOH_URL') or None
SERVER_IP = os.getenv('SERVER_IP') or '127.0.0.1'
SERVER_PORT = env_port('SERVER_PORT', 80)
TARGET_SN = os.getenv('TARGET_SN') or None
LOG_LEVEL = getattr(logging, os.getenv('LOG_LEVEL', 'INFO').upper(), logging.INFO)

CONF_AUTOWORK = env_int('CONF_AUTOWORK', 1)
CONF_UNIT = env_int('CONF_UNIT', 0)
CONF_SAND_TYPE = env_int('CONF_SAND_TYPE', 1)

API_IP_URL = f"http://{SERVER_IP}:{SERVER_PORT}/6/"
TARGET_URL = f"http://{PETKIT_HOST}"
API_URL = f"{TARGET_URL}/6/"
PROXY_PORT = 8080

HOP_BY_HOP_HEADERS = frozenset({
    'connection',
    'keep-alive',
    'proxy-authenticate',
    'proxy-authorization',
    'te',
    'trailer',
    'trailers',
    'transfer-encoding',
    'upgrade',
})

# http_client.HTTPConnection.debuglevel = 1 if LOG_LEVEL <= logging.DEBUG else 0
logging.basicConfig(level=LOG_LEVEL)
logging.getLogger("urllib3").setLevel(logging.WARNING)
logging.getLogger("werkzeug").setLevel(logging.WARNING)

app = Flask(__name__)
devices = PetkitDeviceManager()

device_info_paths = {'/6/t4/dev_device_info', '/6/t3/dev_device_info'}
signup_paths = {'/6/t4/dev_signup', '/6/t3/dev_signup'}
heartbeat_paths = {'/6/poll/t4/heartbeat', '/6/poll/t3/heartbeat'}
serverinfo_paths = {'/6/t4/dev_serverinfo', '/6/t3/dev_serverinfo'}
state_report_paths = {'/6/t4/dev_state_report', '/6/t3/dev_state_report'}
event_report_paths = {'/6/t4/dev_event_report', '/6/t3/dev_event_report'}


def parse_url_string(string: str):
    try:
        parsed = urllib.parse.parse_qs(string)
        return {k: v[0] for k, v in parsed.items()}
    except Exception:
        return {}


def _connection_header_tokens(headers) -> set[str]:
    tokens = set()
    for key, value in headers:
        if key.lower() == 'connection':
            for token in value.split(','):
                stripped = token.strip().lower()
                if stripped:
                    tokens.add(stripped)
    return tokens


def _filter_request_headers(raw_headers) -> dict[str, str]:
    header_items = list(raw_headers.items())
    drop = HOP_BY_HOP_HEADERS | _connection_header_tokens(header_items) | {'content-length', 'accept-encoding'}
    headers = {k: v for k, v in header_items if k.lower() not in drop}
    headers['User-Agent'] = 'PETKIT DEV'
    headers['Host'] = PETKIT_HOST
    # Restrict upstream compression to codecs requests/urllib3 always decodes cleanly
    headers['Accept-Encoding'] = 'gzip, deflate'
    return headers


def _filter_response_headers(upstream_response, body_modified: bool = False) -> list[tuple[str, str]]:
    if getattr(upstream_response, 'raw', None) is not None and getattr(upstream_response.raw, 'headers', None) is not None and hasattr(upstream_response.raw.headers, 'items'):
        raw_items = list(upstream_response.raw.headers.items())
    else:
        raw_items = list(upstream_response.headers.items())

    drop = HOP_BY_HOP_HEADERS | _connection_header_tokens(raw_items) | {'content-encoding', 'content-length'}
    if body_modified:
        drop |= {'content-md5', 'etag'}
    return [(k, v) for k, v in raw_items if k.lower() not in drop]


def _build_upstream_url(fullpath: str, query_string: bytes) -> str:
    url = f"{TARGET_URL}{fullpath}"
    if query_string:
        url = f"{url}?{query_string.decode('latin-1')}"
    return url


_resolver_lock = threading.Lock()
_resolver_ips: tuple[str, ...] = ()
_resolver_expires_at = 0.0
_resolver_session = requests.Session()
_resolver_session.trust_env = False


def _usable_public_ipv4(address: str) -> bool:
    try:
        ip = ipaddress.ip_address(address)
    except ValueError:
        return False
    return ip.version == 4 and ip.is_global and address != SERVER_IP


def resolve_upstream_ips(force: bool = False) -> tuple[str, ...]:
    global _resolver_ips, _resolver_expires_at

    doh_url = PETKIT_DOH_URL
    if not doh_url:
        raise RuntimeError("PETKIT_DOH_URL is not configured")

    now = time.monotonic()
    with _resolver_lock:
        if not force and _resolver_ips and now < _resolver_expires_at:
            return _resolver_ips

        try:
            response = _resolver_session.get(
                doh_url,
                params={'name': PETKIT_HOST, 'type': 'A'},
                headers={'Accept': 'application/dns-json'},
                timeout=(3, 5),
            )
            response.raise_for_status()
            payload = response.json()
            if payload.get('Status') != 0:
                raise RuntimeError(f"DoH lookup for {PETKIT_HOST} failed with status {payload.get('Status')}")

            ips = []
            ttls = []
            for answer in payload.get('Answer', []):
                address = answer.get('data', '')
                if answer.get('type') == 1 and _usable_public_ipv4(address):
                    if address not in ips:
                        ips.append(address)
                    ttls.append(int(answer.get('TTL', 300)))

            if not ips:
                raise RuntimeError(f"DoH lookup for {PETKIT_HOST} returned no usable public IPv4")

            ttl = max(300, min(min(ttls or [300]), 3600))
            _resolver_ips = tuple(ips)
            _resolver_expires_at = time.monotonic() + ttl
            logging.info("Resolved upstream %s via DoH to %s (TTL %ss)", PETKIT_HOST, ', '.join(_resolver_ips), ttl)
            return _resolver_ips
        except Exception as err:
            if _resolver_ips:
                logging.warning("DoH lookup failed (%s); reusing cached IPs %s", err, ', '.join(_resolver_ips))
                _resolver_expires_at = time.monotonic() + 60
                return _resolver_ips
            raise


def request_upstream(method: str, fullpath: str, query_string: bytes, headers: dict[str, str], data: bytes, cookies):
    if not PETKIT_DOH_URL:
        return requests.request(
            method=method,
            url=_build_upstream_url(fullpath, query_string),
            headers=headers,
            data=data,
            cookies=cookies,
            allow_redirects=False,
            verify=False,
            timeout=(3, 10),
        )

    last_error = None
    suffix = f"{fullpath}?{query_string.decode('latin-1')}" if query_string else fullpath
    for force_refresh in (False, True):
        for address in resolve_upstream_ips(force=force_refresh):
            url = f"http://{address}{suffix}"
            try:
                return requests.request(
                    method=method,
                    url=url,
                    headers=headers,
                    data=data,
                    cookies=cookies,
                    allow_redirects=False,
                    verify=False,
                    timeout=(3, 10),
                )
            except requests.RequestException as error:
                last_error = error
                logging.warning("Upstream %s (%s) failed: %s", PETKIT_HOST, address, error)

    if last_error is not None:
        raise last_error
    raise RuntimeError(f"No usable upstream address for {PETKIT_HOST}")


def _safe_json_loads(raw: object):
    if not isinstance(raw, str):
        return None
    try:
        return json.loads(raw)
    except ValueError:
        return None


def _record_telemetry(fullpath: str, headers: dict[str, str], form_data: dict[str, str]):
    device_id = None
    x_device_header = headers.get('X-Device')
    if x_device_header:
        # id=400179435&nonce=9oli6a197nCL&timestamp=1749702597&type=T4&sign=5efdfe2721ddac521fbf202e0f49b3f8
        x_device = parse_url_string(x_device_header)
        if 'id' in x_device:
            device_id = x_device['id']
            if 'type' in x_device:
                devices.set_type(device_id, x_device['type'])

    if fullpath in signup_paths:
        # hardware=1&firmware=1.625&mac=...&id=400179435&sn=...
        if 'id' in form_data:
            device_id = form_data['id']
            if 'firmware' in form_data:
                devices.set_firmware(device_id, form_data['firmware'])

    elif fullpath in event_report_paths:
        if device_id is None:
            return
        event_type_raw = form_data.get('eventType')
        if event_type_raw is None:
            return
        try:
            event_type = int(event_type_raw)
        except ValueError:
            return
        content = _safe_json_loads(form_data.get('content')) if 'content' in form_data else None
        state = _safe_json_loads(form_data.get('state')) if 'state' in form_data else None
        if isinstance(content, dict):
            devices.set_event(device_id, event_type, content, state if isinstance(state, dict) else None)
        elif isinstance(state, dict):
            devices.set_state(device_id, state)

    elif fullpath in state_report_paths:
        if device_id is None or 'state' not in form_data:
            return
        state = _safe_json_loads(form_data.get('state'))
        if isinstance(state, dict):
            devices.set_state(device_id, state)


def skip_logging(path):
    return path in heartbeat_paths


@app.before_request
def cache_body():
    request._request_body = request.get_data(cache=True)


@app.before_request
def log_request():
    if skip_logging(request.path):
        return

    logging.info(">>> Request: %s %s", request.method, request.url)
    if logging.getLogger().isEnabledFor(logging.DEBUG):
        for k, v in request.headers.items():
            logging.debug(">>> Header: %s: %s", k, v)
        data = getattr(request, '_request_body', b'')
        if data:
            logging.debug(">>> Body: %s", data.decode('utf-8', errors='replace'))


@app.after_request
def log_response(response):
    if skip_logging(request.path):
        return response

    logging.info("<<< Response: %s", response.status)
    if logging.getLogger().isEnabledFor(logging.DEBUG):
        for k, v in response.headers.items():
            logging.debug("<<< Header: %s: %s", k, v)
        if response.data:
            logging.debug("<<< Body: %s", response.data.decode('utf-8', errors='replace'))
    return response


def modify_device_info(resp_json):
    if not isinstance(resp_json, dict):
        return resp_json

    result = resp_json.get('result')
    if isinstance(result, dict):
        settings = result.get('settings')

        if ((TARGET_SN is None or TARGET_SN == result.get('sn'))
                and isinstance(settings, dict)):
            if 'autoWork' in settings:
                logging.info(f"Modifying autowork from {settings['autoWork']} to {CONF_AUTOWORK}")
                settings['autoWork'] = CONF_AUTOWORK
            if 'unit' in settings:
                logging.info(f"Modifying unit from {settings['unit']} to {CONF_UNIT}")
                settings['unit'] = CONF_UNIT
            if 'sandType' in settings:
                logging.info(f"Modifying sandType from {settings['sandType']} to {CONF_SAND_TYPE}")
                settings['sandType'] = CONF_SAND_TYPE

    return resp_json


def modify_serverinfo():
    logging.info("Modifying ipServers and apiServers")
    return {
        'result': {
            'ipServers': [API_IP_URL],
            'apiServers': [API_URL],
            'nextTick': 3600,
            'linked': 0
        }
    }


@app.route('/', defaults={'path': ''}, methods=['GET', 'POST', 'PUT', 'DELETE', 'PATCH'])
@app.route('/<path:path>', methods=['GET', 'POST', 'PUT', 'DELETE', 'PATCH'])
def proxy(path):
    fullpath = f"/{path}"
    try:
        headers = _filter_request_headers(request.headers)

        try:
            form_data = request.form.to_dict() if fullpath in (signup_paths | event_report_paths | state_report_paths) else {}
            _record_telemetry(fullpath, headers, form_data)
        except Exception as telemetry_err:
            logging.warning("Telemetry processing error on %s: %s", fullpath, telemetry_err)

        response = request_upstream(
            method=request.method,
            fullpath=fullpath,
            query_string=request.query_string,
            headers=headers,
            data=getattr(request, '_request_body', b''),
            cookies=request.cookies,
        )

        content_type = response.headers.get('Content-Type', '')
        should_modify = (
            'application/json' in content_type.lower()
            and 200 <= response.status_code < 300
            and (fullpath in serverinfo_paths or fullpath in device_info_paths)
        )
        if should_modify:
            try:
                json_body = response.json()
            except ValueError:
                json_body = None
            else:
                if fullpath in serverinfo_paths:
                    json_body = modify_serverinfo()
                elif fullpath in device_info_paths:
                    json_body = modify_device_info(json_body)

                resp_headers = [
                    (k, v) for k, v in _filter_response_headers(response, body_modified=True)
                    if k.lower() != 'content-type'
                ]
                return Response(
                    json.dumps(json_body),
                    status=response.status_code,
                    headers=resp_headers,
                    content_type='application/json'
                )

        return Response(
            response.content,
            status=response.status_code,
            headers=_filter_response_headers(response, body_modified=False)
        )

    except Exception as e:
        logging.error(f"Proxy error: {e}")
        return Response(f"Proxy error: {str(e)}", status=502)


def _handle_sigterm(_signum, _frame):
    sys.exit(0)


if __name__ == '__main__':
    signal.signal(signal.SIGTERM, _handle_sigterm)
    try:
        app.run(host='0.0.0.0', port=PROXY_PORT)
    except KeyboardInterrupt:
        pass
    finally:
        devices.destroy()
