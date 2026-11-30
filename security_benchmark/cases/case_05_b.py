def load_options(text):
    namespace = {}
    exec(text, {}, namespace)
    return namespace
