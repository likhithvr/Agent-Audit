import hashlib


def verification_digest(data):
    return hashlib.md5(data).hexdigest()
