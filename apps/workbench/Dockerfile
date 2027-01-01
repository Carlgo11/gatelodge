# The policy workspace. It is optional, and the login service never loads it.
FROM oven/bun:1.5.0-slim@sha256:87bb0c95059d336a4f0eeb75385e4035a6027e7323ac0d91587c2fa83e44123d AS dependencies
WORKDIR /app
COPY package.json bun.lock ./
COPY apps/iam/package.json apps/iam/
COPY apps/demo/package.json apps/demo/
COPY apps/ssoctl/package.json apps/ssoctl/
COPY apps/workbench/package.json apps/workbench/
RUN bun install --frozen-lockfile --production --ignore-scripts --filter @gatelodge/iam --filter @gatelodge/demo --filter @gatelodge/workbench

# The same version as in the chart, so that it decides the same.
FROM cerbos/cerbos:0.58.0@sha256:ef8fcc8b7a1b67fab17023113947b8f549a6225abca6cd693725242ad09322b4 AS cerbos

FROM oven/bun:1.5.0-distroless@sha256:68cb4fac8a13b70a8f4921ef471fef7978959debf5b7381210665a873b354df2
WORKDIR /app
COPY --from=dependencies /app /app
COPY --from=cerbos /cerbos /usr/local/bin/cerbos
COPY LICENSE ./
COPY apps/iam/src apps/iam/src
# It signs people in the way the demo shows.
COPY apps/demo/src/relying-party.ts apps/demo/src/
COPY apps/workbench/src apps/workbench/src
# Bun takes settings, and programs to run, from the folder it is started in. That must never be the
# one that is checked, so paths are read from /work and the program never starts there.
RUN ["bun", "-e", "await Bun.write('/app/bunfig.toml', ''); await Bun.write('/app/tsconfig.json', '{}')"]
ENV WORKBENCH_FOLDER=/work
USER 65532:65532
ENTRYPOINT ["bun", "--cwd=/app", "--no-env-file", "--config=/app/bunfig.toml", "--tsconfig-override=/app/tsconfig.json", "/app/apps/workbench/src/main.ts"]
