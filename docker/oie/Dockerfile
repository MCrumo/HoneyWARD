# Open Integration Engine 4.7.0 (MPL-2.0) on the official Java 17 runtime, multi-arch (arm64/amd64).
# The upstream image is amd64-only and stuck at 4.5.2, hence this build from the release tarball,
# which build-oie-image.sh downloads and checks against the release's sha256sums.
FROM eclipse-temurin:17-jre
COPY oie /opt/oie
WORKDIR /opt/oie
EXPOSE 8080 8443
CMD ["./oieserver"]
