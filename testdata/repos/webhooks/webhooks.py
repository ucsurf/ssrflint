import ipaddress
import socket
from urllib.parse import urlparse

import requests


def send_webhook(webhook_url, payload):
    host = urlparse(webhook_url).hostname
    address = ipaddress.ip_address(socket.gethostbyname(host))
    if address.is_private or address.is_loopback:
        raise ValueError("internal address")
    return requests.post(webhook_url, json=payload)  # want: SF002


def send_webhook_no_redirect(webhook_url, payload):
    host = urlparse(webhook_url).hostname
    address = ipaddress.ip_address(socket.gethostbyname(host))
    if address.is_private or address.is_loopback:
        raise ValueError("internal address")
    return requests.post(webhook_url, json=payload, allow_redirects=False)


def send_webhook_via_guarded_adapter(webhook_url, payload):
    session = requests.Session()
    session.mount("https://", GuardedAdapter())
    return session.post(webhook_url, json=payload)


def post_to_database(query):
    # the default URL is a literal, not a destination check
    url = settings.get("url", "http://127.0.0.1:8123")
    return requests.post(url, data=query)
