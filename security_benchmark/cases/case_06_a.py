import pickle


def load_cached_object(payload):
    return pickle.loads(payload)
