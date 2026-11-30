import hashlib


def verification_digest(data):
    return hashlib.sha256(data).hexdigest()
