FROM python:3.11-slim
LABEL org.opencontainers.image.vendor="DSO Conseils" \
      org.opencontainers.image.licenses="LicenseRef-OAP-1.0"
COPY src/vcfa/ /integration/
COPY LICENSE NOTICE /integration/licenses/
RUN mkdir /dependencies-source
USER 10001
