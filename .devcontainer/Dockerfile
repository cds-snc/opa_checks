# See here for image contents: https://github.com/devcontainers/images/tree/main/src/base-debian

# [Choice] Debian version: trixie, bookworm
ARG VARIANT="trixie"
FROM mcr.microsoft.com/devcontainers/base:2-${VARIANT}

# Set automatically by BuildKit (amd64 or arm64); fall back to the build host's architecture.
ARG TARGETARCH

ARG OPA_VERSION
RUN ARCH="${TARGETARCH:-$(dpkg --print-architecture)}" \
  && curl -fsSL -o opa "https://openpolicyagent.org/downloads/${OPA_VERSION}/opa_linux_${ARCH}_static" \
  && curl -fsSL -o opa.sha256 "https://openpolicyagent.org/downloads/${OPA_VERSION}/opa_linux_${ARCH}_static.sha256" \
  && echo "$(cut -d ' ' -f 1 opa.sha256)  opa" | sha256sum --check --strict \
  && install -m 755 opa /usr/local/bin/opa \
  && rm opa opa.sha256

ARG CONFTEST_VERSION
RUN ARCH="${TARGETARCH:-$(dpkg --print-architecture)}" \
  && case "${ARCH}" in amd64) CONFTEST_ARCH="x86_64" ;; arm64) CONFTEST_ARCH="arm64" ;; *) echo "Unsupported architecture: ${ARCH}" && exit 1 ;; esac \
  && FILE="conftest_${CONFTEST_VERSION}_Linux_${CONFTEST_ARCH}.tar.gz" \
  && curl -fsSLO "https://github.com/open-policy-agent/conftest/releases/download/v${CONFTEST_VERSION}/${FILE}" \
  && curl -fsSLO "https://github.com/open-policy-agent/conftest/releases/download/v${CONFTEST_VERSION}/checksums.txt" \
  && grep " ${FILE}\$" checksums.txt | sha256sum --check --strict \
  && tar -zxf "${FILE}" conftest \
  && install -m 755 conftest /usr/local/bin/conftest \
  && rm conftest "${FILE}" checksums.txt

ARG TERRAFORM_VERSION
RUN ARCH="${TARGETARCH:-$(dpkg --print-architecture)}" \
  && FILE="terraform_${TERRAFORM_VERSION}_linux_${ARCH}.zip" \
  && curl -fsSLO "https://releases.hashicorp.com/terraform/${TERRAFORM_VERSION}/${FILE}" \
  && curl -fsSLO "https://releases.hashicorp.com/terraform/${TERRAFORM_VERSION}/terraform_${TERRAFORM_VERSION}_SHA256SUMS" \
  && grep " ${FILE}\$" "terraform_${TERRAFORM_VERSION}_SHA256SUMS" | sha256sum --check --strict \
  && unzip -q "${FILE}" terraform \
  && install -m 755 terraform /usr/local/bin/terraform \
  && rm terraform "${FILE}" "terraform_${TERRAFORM_VERSION}_SHA256SUMS"

COPY packages.txt ./
RUN apt-get update && export DEBIAN_FRONTEND=noninteractive \
  && xargs apt-get -y --no-install-recommends install < packages.txt \
  && apt-get autoremove -y && apt-get clean -y && rm -rf /var/lib/apt/lists/* packages.txt
