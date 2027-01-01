# The login service, worker, operator, provisioning and migrations. The command picks which one runs.
FROM oven/bun:1.5.0-slim@sha256:87bb0c95059d336a4f0eeb75385e4035a6027e7323ac0d91587c2fa83e44123d AS dependencies
WORKDIR /app
COPY package.json bun.lock ./
COPY apps/iam/package.json apps/iam/
COPY apps/demo/package.json apps/demo/
COPY apps/ssoctl/package.json apps/ssoctl/
COPY apps/workbench/package.json apps/workbench/
RUN bun install --frozen-lockfile --production --ignore-scripts --filter @gatelodge/iam --filter @gatelodge/ssoctl
# Every icon once more as JavaScript, which nothing here uses.
RUN rm apps/iam/node_modules/simple-icons/index.*
# What "ssoctl --version" says here. Program, chart and image are released with the same one.
ARG VERSION=0.0.0
RUN printf '%s\n' "$VERSION" > version

# No shell and no package manager, so there is little to attack or to patch.
FROM oven/bun:1.5.0-distroless@sha256:68cb4fac8a13b70a8f4921ef471fef7978959debf5b7381210665a873b354df2
WORKDIR /app
COPY --from=dependencies /app ./
COPY LICENSE ./
COPY migrations/iam migrations/iam
# The browser scripts are built from here at startup.
COPY apps/iam/src apps/iam/src
# The operator's commands, and the files they hand out.
COPY apps/ssoctl/src apps/ssoctl/src
COPY policies policies
COPY deploy/dev/postgres/init.sh deploy/dev/postgres/
COPY deploy/dev/compose.yml deploy/dev/
USER 65532:65532
ENTRYPOINT ["bun"]
CMD ["apps/iam/src/main.ts"]
