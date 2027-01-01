# The demo application, for evaluation sites only. Build it from the root: docker build -f apps/demo/Dockerfile .
FROM oven/bun:1.5.0-slim@sha256:87bb0c95059d336a4f0eeb75385e4035a6027e7323ac0d91587c2fa83e44123d AS dependencies
WORKDIR /app
COPY package.json bun.lock ./
COPY apps/iam/package.json apps/iam/
COPY apps/demo/package.json apps/demo/
RUN bun install --frozen-lockfile --production --ignore-scripts --filter @gatelodge/demo

# No shell and no package manager, so there is little to attack or to patch.
FROM oven/bun:1.5.0-distroless@sha256:68cb4fac8a13b70a8f4921ef471fef7978959debf5b7381210665a873b354df2
WORKDIR /app
COPY --from=dependencies /app ./
COPY apps/demo/LICENSE ./
COPY apps/demo/src apps/demo/src
USER 65532:65532
ENTRYPOINT ["bun"]
CMD ["apps/demo/src/main.ts"]
