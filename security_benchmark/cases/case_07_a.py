import yaml


def load_document(text):
    return yaml.load(text, Loader=yaml.Loader)
