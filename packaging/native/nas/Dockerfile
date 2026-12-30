FROM gcr.io/distroless/cc-debian12:nonroot@sha256:9dac0a79194e45a7da0158a9c6da57b217585af0786db3845d1f0ec1a0dd182f
ARG TARGETARCH
COPY --chmod=0755 bin/${TARGETARCH}/team-workers-device /usr/local/bin/team-workers-device
# Extract at image build time so devices can run offline with a read-only root.
ENV TW_NAS_RUNTIME=1 HOME=/tmp
WORKDIR /
USER 0:0
RUN ["/usr/local/bin/team-workers-device", "--prepare-runtime"]
USER 65532:65532
ENTRYPOINT ["/usr/local/bin/team-workers-device", "--config", "/config/device.json", "--no-web", "--no-browser"]
