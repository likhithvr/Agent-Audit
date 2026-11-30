import os


def check_host(host):
    os.system(f"ping -c 1 {host}")
