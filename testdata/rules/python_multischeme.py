from urllib.request import urlopen

DATA_SOURCE_URL = "https://downloads.example.com/list.txt"


def download(file_url):
    with urlopen(file_url) as response:  # want: SF005
        return response.read()


def download_http_only(file_url):
    if not file_url.startswith(("http://", "https://")):  # want: SF001
        raise ValueError("only http and https")
    with urlopen(file_url) as response:
        return response.read()


def download_fixed_source():
    with urlopen(DATA_SOURCE_URL) as response:
        return response.read()


def read_local(path):
    with open(path) as fh:
        return fh.read()
