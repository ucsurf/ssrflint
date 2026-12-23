BLOCKED_HOSTS = [  # want: SF003
    "localhost",
    "127.0.0.1",
    "0.0.0.0",
]

BLOCKED_HOSTS_V6 = [
    "localhost",
    "127.0.0.1",
    "::1",
]

BLOCKED_NETWORKS = [  # want: SF004
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "169.254.0.0/16",
]

BLOCKED_NETWORKS_ALL = [
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "::1/128",
    "fc00::/7",
]

# Django debug setting: a list of client addresses, not a blocklist
INTERNAL_IPS = [
    "127.0.0.1",
]

ALLOWED_HOSTS = [
    "localhost",
    "127.0.0.1",
]
