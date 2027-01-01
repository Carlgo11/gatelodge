# Playwright's own image plus certutil, so Chromium can trust the disposable CA.
FROM mcr.microsoft.com/playwright:v1.66.1-noble@sha256:6e51ecafc37cbc4a35e851b5610767561f89e7f0de7d2e91032b74a24f854199
RUN apt-get update -qq \
  && apt-get install -yqq --no-install-recommends libnss3-tools \
  && rm -rf /var/lib/apt/lists/*
