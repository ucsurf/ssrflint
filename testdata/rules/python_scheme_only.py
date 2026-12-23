import requests


def fetch_cover(cover_url):
    if not cover_url.startswith(("http://", "https://")):  # want: SF001
        raise ValueError("only http and https are allowed")
    return requests.get(cover_url, allow_redirects=False).content


def fetch_cover_checked(cover_url):
    if not cover_url.startswith(("http://", "https://")):
        raise ValueError("only http and https are allowed")
    if is_private_address(cover_url):
        raise ValueError("internal address")
    return requests.get(cover_url, allow_redirects=False).content


def display_name(feed_url):
    # stripping the scheme for display is not a check
    return feed_url.replace("https://", "").replace("http://", "")


def is_absolute(link):
    # classifying a link is not accepting it for a request
    return link.startswith("http://") or link.startswith("https://")
