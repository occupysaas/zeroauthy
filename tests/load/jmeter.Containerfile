# eclipse-temurin:17-jre
FROM docker.io/library/eclipse-temurin@sha256:5c37b05de9a9177596fcd28dd6ab5d6e68ae5fa5e7f19b0f31b3d3dec9839c6c
WORKDIR /tmp
RUN set -eu; base=https://downloads.apache.org/jmeter/binaries/apache-jmeter-5.6.3.tgz; \
    curl -fsSLO "$base"; curl -fsSLO "$base.sha512"; \
    sha512sum -c apache-jmeter-5.6.3.tgz.sha512; \
    tar xzf apache-jmeter-5.6.3.tgz -C /opt; rm apache-jmeter-5.6.3.tgz*
WORKDIR /load
ENTRYPOINT ["/opt/apache-jmeter-5.6.3/bin/jmeter"]
