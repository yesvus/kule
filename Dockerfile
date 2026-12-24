# The only Kule image. CI builds and publishes it for amd64 and arm64; deploy
# it by the verified OCI index digest, never by a tag.
FROM python:3.15.3-slim-bookworm@sha256:d774b04182cb28e408cc2857045ca7de23fcd4e813e901ea7c7038c0f43c8017 AS wheelhouse
WORKDIR /src
COPY pyproject.toml README.md LICENSE ./
COPY src/ ./src/
RUN python -m pip wheel --no-cache-dir --wheel-dir /wheelhouse .

# Maintained upstream Kubernetes MCP implementation, pinned to an immutable
# multiarch OCI index (ARM64 + AMD64); no secondary Pod or public listener.
# Used only when KULE_K8S_UPSTREAM_ENABLED=1.
FROM ghcr.io/containers/kubernetes-mcp-server@sha256:0340e0cecee07e1e0d587ff4212dcc0c2445d2b1c34b6f3c5b6f3299b3e4fcb5 AS kubernetes-upstream

FROM python:3.15.3-slim-bookworm@sha256:d774b04182cb28e408cc2857045ca7de23fcd4e813e901ea7c7038c0f43c8017 AS runtime
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1
RUN apt-get update \
    && apt-get install -y --no-install-recommends openssh-client \
    && rm -rf /var/lib/apt/lists/*
RUN groupadd --gid 10001 kule \
    && useradd --uid 10001 --gid 10001 --no-create-home --home-dir /nonexistent kule \
    && install -d -m 0700 -o 10001 -g 10001 /var/lib/kule
COPY --from=kubernetes-upstream /app/kubernetes-mcp-server /usr/local/bin/kubernetes-mcp-server
# Exercise the pinned Go binary under each target architecture during CI build.
RUN /usr/local/bin/kubernetes-mcp-server --version >/dev/null
COPY contrib/kubernetes-upstream.toml /usr/local/share/kule/kubernetes-upstream.toml
COPY --from=wheelhouse /wheelhouse /wheelhouse
RUN python -m pip install --no-cache-dir --no-index --find-links=/wheelhouse kule \
    && rm -rf /wheelhouse
COPY examples/config.example.toml /tmp/kule-config-smoke.toml
# Execute installed CLI on both amd64 and arm64 as part of the image build.
RUN python -m pip check \
    && kule --help >/dev/null \
    && KULE_OIDC_CLIENT_SECRET=ci-placeholder \
       KULE_JWT_SIGNING_KEY="$(python -c 'import secrets; print(secrets.token_urlsafe(48))')" \
       kule check-config --config /tmp/kule-config-smoke.toml \
    && rm -f /tmp/kule-config-smoke.toml
WORKDIR /var/lib/kule
USER 10001:10001
# Verify the non-root runtime can create and inspect private persistent state
# on both target architectures. No real credentials or state enter the image.
RUN export KULE_OIDC_CLIENT_SECRET=ci-only-placeholder \
    KULE_JWT_SIGNING_KEY="$(python -c 'import secrets; print(secrets.token_urlsafe(48))')" \
    && kule init --config /var/lib/kule/config.toml \
       --public-url https://mcp.example.com \
       --oidc-config-url https://id.example.com/.well-known/openid-configuration \
       --client-id container-smoke \
    && kule doctor --config /var/lib/kule/config.toml \
    && rm -f /var/lib/kule/config.toml \
    && rm -rf /var/lib/kule/.local \
    && test ! -f /var/lib/kule/config.toml
EXPOSE 8795
ENTRYPOINT ["kule"]
CMD ["serve", "--config", "/var/lib/kule/config.toml"]
