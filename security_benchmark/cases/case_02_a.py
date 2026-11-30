import subprocess


def list_directory(directory):
    subprocess.run(["ls", directory], check=True)
