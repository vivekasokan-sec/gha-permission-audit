# Official CPython slim image. Docker Hub returned HTTP 429 during this
# checkout, so the lab pulled the same library image from the public ECR
# mirror and pinned that manifest digest.
FROM public.ecr.aws/docker/library/python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016

ENV PYTHONDONTWRITEBYTECODE=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PIP_NO_CACHE_DIR=1

RUN useradd --create-home --shell /bin/bash viveka \
    && printf '%s\n' \
        "case \$- in" \
        '    *i*) ;;' \
        '      *) return;;' \
        'esac' \
        "PS1=\"viveka@\$(cat /etc/hostname):\\w\\\$ \"" \
        > /home/viveka/.bashrc \
    && chown viveka:viveka /home/viveka/.bashrc

WORKDIR /opt/gha-permission-audit
COPY requirements/runtime.txt /tmp/runtime.txt
RUN python -m pip install --require-hashes -r /tmp/runtime.txt
COPY . /opt/gha-permission-audit
RUN python -m pip install --no-deps --no-build-isolation .
USER viveka
WORKDIR /home/viveka
