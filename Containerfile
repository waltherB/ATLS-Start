ARG BASE_IMAGE
FROM ${BASE_IMAGE}

LABEL org.opencontainers.image.title="ATLS Simple bootc foundation"
LABEL org.opencontainers.image.description="Development-only OS foundation; not a logging appliance"

RUN dnf -y --exclude=cockpit-ws install podman cockpit-bridge cockpit-storaged cockpit-system firewalld openssh-server sudo \
        openssl shadow-utils jq iproute policycoreutils python3 util-linux lvm2 xfsprogs && \
    dnf clean all

COPY components/cockpit/ /usr/share/cockpit/atls/
COPY components/quadlet/ /usr/share/containers/systemd/
COPY components/vector/ /usr/share/atls/vector/
COPY components/opensearch/ /usr/share/atls/opensearch/
COPY components/host/ /usr/share/atls/host/
COPY .cache/images/cockpit-arm64.oci /usr/share/atls/images/cockpit-arm64.oci
COPY .cache/images/opensearch-arm64.oci /usr/share/atls/images/opensearch-arm64.oci
COPY .cache/images/vector-arm64.oci /usr/share/atls/images/vector-arm64.oci
COPY .cache/images/dashboards-arm64.oci /usr/share/atls/images/dashboards-arm64.oci
RUN install -m 0755 /usr/share/atls/host/atls-enroll /usr/libexec/atls-enroll && \
    install -m 0755 /usr/share/atls/host/atls_setup.py /usr/libexec/atls-setup && \
    install -m 0644 /usr/share/atls/host/atls_search.py /usr/libexec/atls_search.py && \
    install -m 0644 /usr/share/atls/host/atls_dashboards.py /usr/libexec/atls_dashboards.py && \
    install -m 0755 /usr/share/atls/host/atls-load-cockpit /usr/libexec/atls-load-cockpit && \
    install -m 0644 /usr/share/atls/host/atls-enroll.service /usr/lib/systemd/system/ && \
    install -m 0644 /usr/share/atls/host/atls-cockpit-image.service /usr/lib/systemd/system/ && \
    install -m 0644 /usr/share/atls/host/atls-runtime.service \
        /usr/share/atls/host/atls-guardrails.service /usr/share/atls/host/atls-guardrails.timer \
        /usr/share/atls/host/atls-dashboards-start.service \
        /usr/share/atls/host/atls-certificates-renew.service \
        /usr/share/atls/host/atls-certificates-renew.timer \
        /usr/lib/systemd/system/ && \
    install -d /usr/lib/systemd/system/sshd.service.d && \
    install -m 0644 /usr/share/atls/host/sshd-enrollment.conf \
        /usr/lib/systemd/system/sshd.service.d/10-atls-enrollment.conf && \
    systemctl enable atls-enroll.service atls-runtime.service atls-guardrails.timer \
        atls-dashboards-start.service atls-certificates-renew.timer
