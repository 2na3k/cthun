# Static Linux binary from scripts/build-linux.sh (Blood + zig cc); scratch runtime, non-root.
FROM scratch
ARG TARGETARCH=arm64
COPY dist/cthun-linux-${TARGETARCH} /cthun
ENV CTHUN_BIND=0.0.0.0 \
    CTHUN_PORT=8080
EXPOSE 8080
USER 65534:65534
ENTRYPOINT ["/cthun"]
