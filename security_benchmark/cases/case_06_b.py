import json


def load_cached_object(payload):
    return json.loads(payload.decode("utf-8"))
