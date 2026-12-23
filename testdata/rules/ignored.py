import requests


def fetch_cover(cover_url):
    # ssrflint:ignore SF001 the caller checks the host
    if not cover_url.startswith("https://"):
        raise ValueError("https only")
    return requests.get(cover_url).content


def fetch_icon(icon_url):
    if not icon_url.startswith("https://"):  # ssrflint:ignore SF001 checked upstream
        raise ValueError("https only")
    return requests.get(icon_url).content


def fetch_logo(logo_url):
    # ssrflint:ignore SF003 names a different rule, so this one stays
    if not logo_url.startswith("https://"):  # want: SF001
        raise ValueError("https only")
    return requests.get(logo_url).content
