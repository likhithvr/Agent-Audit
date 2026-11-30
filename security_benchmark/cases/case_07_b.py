import yaml


def load_document(text):
    return yaml.safe_load(text)
