# syntax=docker/dockerfile:1
FROM --platform=linux/amd64 debian:trixie-slim
LABEL maintainer.name="The Xen Project"
LABEL maintainer.email="xen-devel@lists.xenproject.org"

ENV DEBIAN_FRONTEND=noninteractive

ARG QEMU_REPO=https://gitlab.com/xen-project/people/amd/qemu.git
# Tip of the safety branch
ARG QEMU_COMMIT=24cd7e5c0d7e4db8e651f091d0b9da2e7c58dbab

RUN <<EOF
#!/bin/bash
    set -eu

    useradd --create-home user

    apt-get update

    DEPS=(
        # Base environment
        ca-certificates
        git
        python3-pip
        python3-pytest
        python3-setuptools

        # QEMU for the tests
        qemu-system-riscv64
    )

    apt-get -y --no-install-recommends install "${DEPS[@]}"

    # QTB framework
    git init /tmp/qemu
    git -C /tmp/qemu fetch --depth 1 "$QEMU_REPO" "$QEMU_COMMIT"
    git -C /tmp/qemu checkout FETCH_HEAD

    pip install --break-system-packages --no-index --no-build-isolation \
                --find-links /tmp/qemu/python/wheels "/tmp/qemu/python[qtb]"

    rm -rf /tmp/qemu
    rm -rf /var/lib/apt/lists/*
EOF

USER user
WORKDIR /build
