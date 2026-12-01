# syntax=docker/dockerfile:1
FROM python:3.12-slim AS builder

WORKDIR /build
COPY . .

RUN python -m pip install --no-cache-dir --prefix=/install .

FROM python:3.12-slim

RUN useradd --create-home --shell /bin/bash trproof

COPY --from=builder /install /usr/local

USER trproof
WORKDIR /home/trproof

ENTRYPOINT ["trproof"]
CMD ["--help"]