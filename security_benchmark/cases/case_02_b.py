import subprocess


def list_directory(directory):
    subprocess.run(f"ls {directory}", shell=True, check=True)
