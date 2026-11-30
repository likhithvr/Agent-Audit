import subprocess


def check_host(host):
    subprocess.run(["ping", "-c", "1", host], check=True)
