ARG BASE_IMAGE
FROM ${BASE_IMAGE}
ARG ATLS_ARCH=arm64

LABEL org.opencontainers.image.title="ATLS Start bootc foundation"
LABEL org.opencontainers.image.description="Development-only OS foundation; not a logging appliance"

RUN dnf -y --exclude=cockpit-ws install podman cockpit-bridge cockpit-storaged cockpit-system firewalld NetworkManager openssh-server sudo \
        openssl shadow-utils jq iproute policycoreutils python3 python3-pip util-linux lvm2 xfsprogs \
        qemu-guest-agent open-vm-tools && \
    dnf clean all

COPY requirements-s3.txt /usr/share/atls/requirements-s3.txt
COPY .cache/s3-wheels/ /usr/share/atls/s3-wheels/
RUN python3 -m pip install --no-index --require-hashes --find-links=/usr/share/atls/s3-wheels \
        --target=/usr/libexec/atls-vendor -r /usr/share/atls/requirements-s3.txt

COPY components/cockpit/ /usr/share/cockpit/atls/
COPY components/quadlet/ /usr/share/containers/systemd/
COPY components/vector/ /usr/share/atls/vector/
COPY components/opensearch/ /usr/share/atls/opensearch/
COPY components/host/ /usr/share/atls/host/
COPY .cache/images/cockpit-${ATLS_ARCH}.oci /usr/share/atls/images/cockpit-${ATLS_ARCH}.oci
COPY .cache/images/opensearch-${ATLS_ARCH}.oci /usr/share/atls/images/opensearch-${ATLS_ARCH}.oci
COPY .cache/images/vector-${ATLS_ARCH}.oci /usr/share/atls/images/vector-${ATLS_ARCH}.oci
COPY .cache/images/dashboards-${ATLS_ARCH}.oci /usr/share/atls/images/dashboards-${ATLS_ARCH}.oci
COPY .cache/images/rustfs-${ATLS_ARCH}.oci /usr/share/atls/images/rustfs-${ATLS_ARCH}.oci
RUN install -m 0755 /usr/share/atls/host/atls-enroll /usr/libexec/atls-enroll && \
    install -m 0755 /usr/share/atls/host/atls_network.py /usr/sbin/atls-network && \
    install -m 0755 /usr/share/atls/host/atls_ifconfig.py /usr/libexec/atls-ifconfig && \
    install -m 0755 /usr/share/atls/host/atls_setup.py /usr/libexec/atls-setup && \
    install -m 0644 /usr/share/atls/host/atls_setup.py /usr/libexec/atls_setup.py && \
    install -m 0755 /usr/share/atls/host/atls_health.py /usr/libexec/atls-health && \
    install -m 0644 /usr/share/atls/host/atls_search.py /usr/libexec/atls_search.py && \
    install -m 0644 /usr/share/atls/host/atls_archive.py /usr/libexec/atls_archive.py && \
    install -m 0644 /usr/share/atls/host/atls_forensics.py /usr/libexec/atls_forensics.py && \
    install -m 0644 /usr/share/atls/host/atls_listeners.py /usr/libexec/atls_listeners.py && \
    install -m 0644 /usr/share/atls/host/atls_platform.py /usr/libexec/atls_platform.py && \
    install -m 0644 /usr/share/atls/host/atls_dashboards.py /usr/libexec/atls_dashboards.py && \
    install -m 0755 /usr/share/atls/host/atls-load-cockpit /usr/libexec/atls-load-cockpit && \
    install -m 0644 /usr/share/atls/host/atls-enroll.service /usr/lib/systemd/system/ && \
    python3 /usr/libexec/atls_platform.py configure-quadlets "$ATLS_ARCH" && \
    install -m 0644 /usr/share/atls/host/atls-cockpit-image.service /usr/lib/systemd/system/ && \
    install -m 0644 /usr/share/atls/host/atls-runtime.service \
        /usr/share/atls/host/atls-guardrails.service /usr/share/atls/host/atls-guardrails.timer \
        /usr/share/atls/host/atls-health.service /usr/share/atls/host/atls-health.timer \
        /usr/share/atls/host/atls-dashboards-start.service \
        /usr/share/atls/host/atls-certificates-renew.service \
        /usr/share/atls/host/atls-certificates-renew.timer \
        /usr/lib/systemd/system/ && \
    install -d /usr/lib/systemd/system/sshd.service.d && \
    install -m 0644 /usr/share/atls/host/sshd-enrollment.conf \
        /usr/lib/systemd/system/sshd.service.d/10-atls-enrollment.conf && \
    systemctl enable atls-enroll.service atls-runtime.service atls-guardrails.timer atls-health.timer \
        atls-dashboards-start.service atls-certificates-renew.timer \
        qemu-guest-agent.service vmtoolsd.service

RUN mkdir /run/atls-quadlet-check && \
    QUADLET_UNIT_DIRS=/usr/share/containers/systemd \
        /usr/lib/systemd/system-generators/podman-system-generator --no-kmsg-log /run/atls-quadlet-check && \
    test -s /run/atls-quadlet-check/atls-cockpit.service && \
    test -s /run/atls-quadlet-check/atls-archive.service && \
    rm -rf /run/atls-quadlet-check
