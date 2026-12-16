FROM python:3.12-slim

LABEL org.opencontainers.image.title="osintr" \
      org.opencontainers.image.description="Strumento OSINT con verdetto motivato" \
      org.opencontainers.image.licenses="MIT"

WORKDIR /app
COPY pyproject.toml README.md LICENSE NOTICE ./
COPY osintr ./osintr
RUN pip install --no-cache-dir . \
    && useradd --create-home osintr
USER osintr
WORKDIR /home/osintr
ENTRYPOINT ["osintr"]
CMD ["--demo"]
