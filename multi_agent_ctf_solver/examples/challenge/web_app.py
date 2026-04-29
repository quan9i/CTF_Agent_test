# Demo vulnerable-like source for static analysis only.
# Do not deploy this file as a real application.

DEBUG = True
SECRET_KEY = "demo_secret_for_ctf_training"


def render_profile(name):
    template = "Hello {{ user }}"
    return template.replace("{{ user }}", name)
