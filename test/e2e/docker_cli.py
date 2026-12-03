"""Run bounded Docker commands against the fixture's local daemon."""

import os

from process import output


def docker(*args):
    env = {key: value for key, value in os.environ.items() if key not in (
        "DOCKER_HOST", "DOCKER_CONTEXT", "DOCKER_TLS_VERIFY", "DOCKER_CERT_PATH",
    )}
    return output(["docker", "--host=unix:///var/run/docker.sock", *args], env=env, timeout=90).stdout.decode().strip()
