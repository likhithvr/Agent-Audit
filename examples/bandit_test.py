import subprocess


def display_account_name(account_name):
    command = f"echo {account_name}"
    subprocess.run(command, shell=True, check=True)
