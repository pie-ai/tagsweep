# Runtime image around the prebuilt, statically linked musl binaries.
#
# busybox rather than scratch: CI systems such as GitLab run `script:` lines
# through a shell inside the job image. No CA bundle is needed — the public
# web PKI roots are compiled into the binary; an internal CA is passed with
# --ca-cert or by mounting /etc/ssl/certs.
#
# The release workflow places the binaries in dist/<arch><variant>/ before
# `docker buildx build --platform linux/amd64,linux/arm64,linux/arm/v7`.
FROM busybox:musl
ARG TARGETARCH
ARG TARGETVARIANT
COPY dist/${TARGETARCH}${TARGETVARIANT}/tagsweep /usr/local/bin/tagsweep
USER 65534:65534
# No ENTRYPOINT on purpose: GitLab would need `entrypoint: [""]` otherwise.
CMD ["tagsweep", "--help"]
