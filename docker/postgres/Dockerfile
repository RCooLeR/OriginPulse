# syntax=docker/dockerfile:1
# check=error=true

FROM postgres:18.7-trixie@sha256:64c8b0d31e4ab6ea665e8426ea406a94bf52de3c05b3a4a8bf713704eefa9328 AS postgres-base

# gosu 1.20 updates moby/sys/user to fix CVE-2026-61801.
ENV GOSU_VERSION=1.20

FROM postgres-base AS gosu-download

# Verify the release with the signing key used by the official PostgreSQL image.
RUN set -eux; \
    apt-get update; \
    apt-get install -y --no-install-recommends ca-certificates wget; \
    arch="$(dpkg --print-architecture | awk -F- '{ print $NF }')"; \
    release="https://github.com/tianon/gosu/releases/download/${GOSU_VERSION}/gosu-${arch}"; \
    wget --quiet -O /tmp/gosu "$release"; \
    wget --quiet -O /tmp/gosu.asc "$release.asc"; \
    export GNUPGHOME="$(mktemp -d)"; \
    gpg --batch --keyserver hkps://keys.openpgp.org --recv-keys B42F6819007F00F88E364FD4036A9C25BF357DD4; \
    gpg --batch --verify /tmp/gosu.asc /tmp/gosu

FROM postgres-base

COPY --from=gosu-download --chmod=0755 /tmp/gosu /usr/local/bin/gosu
RUN set -eu; \
    version="$(gosu --version)"; \
    test "${version%% *}" = "$GOSU_VERSION"; \
    gosu postgres true

# Install Debian's security fixes until the official base includes them.
# Remove Debian's build-generated default certificate and key. PostgreSQL does not use them.
RUN apt-get update \
    && apt-get install -y --no-install-recommends --only-upgrade \
        zlib1g libgssapi-krb5-2 libk5crypto3 libkrb5-3 libkrb5support0 \
        libssl3t64 openssl openssl-provider-legacy libzstd1 zstd \
        libc-bin libc-l10n libc6 locales login.defs \
    && dpkg --compare-versions "$(dpkg-query -W -f='${Version}' zlib1g)" ge '1:1.3.dfsg+really1.3.1-1+deb13u1' \
    && for package in libgssapi-krb5-2 libk5crypto3 libkrb5-3 libkrb5support0; do \
        dpkg --compare-versions "$(dpkg-query -W -f='${Version}' "$package")" ge '1.21.3-5+deb13u2' || exit 1; \
    done \
    && for package in libssl3t64 openssl openssl-provider-legacy; do \
        dpkg --compare-versions "$(dpkg-query -W -f='${Version}' "$package")" ge '3.5.10-1~deb13u1' || exit 1; \
    done \
    && for package in libzstd1 zstd; do \
        dpkg --compare-versions "$(dpkg-query -W -f='${Version}' "$package")" ge '1.5.7+dfsg-1+deb13u1' || exit 1; \
    done \
    && for package in libc-bin libc-l10n libc6 locales; do \
        dpkg --compare-versions "$(dpkg-query -W -f='${Version}' "$package")" ge '2.41-12+deb13u6' || exit 1; \
    done \
    && dpkg --compare-versions "$(dpkg-query -W -f='${Version}' login.defs)" ge '1:4.17.5-0+deb13u1' \
    && rm -f /etc/ssl/certs/ssl-cert-snakeoil.pem /etc/ssl/private/ssl-cert-snakeoil.key \
    && rm -rf /var/lib/apt/lists/*
