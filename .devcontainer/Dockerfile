# See here for image contents: https://github.com/devcontainers/images/tree/main/src/base-debian

# [Choice] Debian version: trixie, bookworm
ARG VARIANT="trixie"
FROM mcr.microsoft.com/devcontainers/base:2-${VARIANT}

# Set automatically by BuildKit (amd64 or arm64); fall back to the build host's architecture.
ARG TARGETARCH

# Tool versions and the SHA-256 of each architecture's release asset. Update a
# version together with its checksums from the release's published checksum file.
ARG OPA_VERSION="v1.23.0"
ARG OPA_SHA256_AMD64="5a3fe2aee94c370a5cdf59acca2101e2a48ae17d2cf911d45f0af6cdd3fe4e6a"
ARG OPA_SHA256_ARM64="488a597d39a09eb2909663f75d6ab918bcf38cd31a67c4475eb73313938fbd6b"

ARG CONFTEST_VERSION="0.71.1"
ARG CONFTEST_SHA256_AMD64="c3f6b2a753bd56e377a1e51a95ae3e057f926f2e9139f7d5b5dfbbaf810f7985"
ARG CONFTEST_SHA256_ARM64="218c682e110ae7e826dc14a746a6f9b43eb782643dbe730b771fd305634e3f47"

ARG TERRAFORM_VERSION="1.5.7"
ARG TERRAFORM_SHA256_AMD64="c0ed7bc32ee52ae255af9982c8c88a7a4c610485cf1d55feeb037eab75fa082c"
ARG TERRAFORM_SHA256_ARM64="f4b4ad7c6b6088960a667e34495cae490fb072947a9ff266bf5929f5333565e4"

RUN ARCH="${TARGETARCH:-$(dpkg --print-architecture)}" \
  && case "${ARCH}" in amd64) SHA256="${OPA_SHA256_AMD64}" ;; arm64) SHA256="${OPA_SHA256_ARM64}" ;; *) echo "Unsupported architecture: ${ARCH}" && exit 1 ;; esac \
  && curl -fsSL -o opa "https://openpolicyagent.org/downloads/${OPA_VERSION}/opa_linux_${ARCH}_static" \
  && echo "${SHA256}  opa" | sha256sum --check --strict \
  && install -m 755 opa /usr/local/bin/opa \
  && rm opa

RUN ARCH="${TARGETARCH:-$(dpkg --print-architecture)}" \
  && case "${ARCH}" in amd64) CONFTEST_ARCH="x86_64" SHA256="${CONFTEST_SHA256_AMD64}" ;; arm64) CONFTEST_ARCH="arm64" SHA256="${CONFTEST_SHA256_ARM64}" ;; *) echo "Unsupported architecture: ${ARCH}" && exit 1 ;; esac \
  && FILE="conftest_${CONFTEST_VERSION}_Linux_${CONFTEST_ARCH}.tar.gz" \
  && curl -fsSLO "https://github.com/open-policy-agent/conftest/releases/download/v${CONFTEST_VERSION}/${FILE}" \
  && echo "${SHA256}  ${FILE}" | sha256sum --check --strict \
  && tar -zxf "${FILE}" conftest \
  && install -m 755 conftest /usr/local/bin/conftest \
  && rm conftest "${FILE}"

RUN ARCH="${TARGETARCH:-$(dpkg --print-architecture)}" \
  && case "${ARCH}" in amd64) SHA256="${TERRAFORM_SHA256_AMD64}" ;; arm64) SHA256="${TERRAFORM_SHA256_ARM64}" ;; *) echo "Unsupported architecture: ${ARCH}" && exit 1 ;; esac \
  && FILE="terraform_${TERRAFORM_VERSION}_linux_${ARCH}.zip" \
  && curl -fsSLO "https://releases.hashicorp.com/terraform/${TERRAFORM_VERSION}/${FILE}" \
  && echo "${SHA256}  ${FILE}" | sha256sum --check --strict \
  && unzip -q "${FILE}" terraform \
  && install -m 755 terraform /usr/local/bin/terraform \
  && rm terraform "${FILE}"

COPY packages.txt ./
RUN apt-get update && export DEBIAN_FRONTEND=noninteractive \
  && xargs apt-get -y --no-install-recommends install < packages.txt \
  && apt-get autoremove -y && apt-get clean -y && rm -rf /var/lib/apt/lists/* packages.txt
