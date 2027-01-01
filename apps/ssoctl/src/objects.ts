// What this program reads of the cluster's answers. An object that is anything else counts as not seen.
import { z } from "zod";
import { APPLICATION_STATES } from "../../iam/src/operator-answers.ts";

const labels = z.record(z.string(), z.string()).optional();
const conditions = z
  .array(z.object({ type: z.string(), status: z.string(), message: z.string().optional() }))
  .optional();

const items = z.array(z.object({ key: z.string() })).optional();
const volume = z.object({
  name: z.string(),
  secret: z.object({ items, secretName: z.string() }).optional(),
  projected: z
    .object({
      sources: z
        .array(z.object({ secret: z.object({ items, name: z.string() }).optional() }))
        .optional(),
    })
    .optional(),
});
export type Volume = z.infer<typeof volume>;
export const deployment = z.object({
  metadata: z.object({ name: z.string(), labels, generation: z.int().optional() }),
  spec: z.object({
    replicas: z.int().optional(),
    template: z.object({
      spec: z.object({
        containers: z.array(
          z.object({
            name: z.string(),
            env: z
              .array(
                z.object({
                  name: z.string(),
                  value: z.string().optional(),
                  valueFrom: z
                    .object({
                      secretKeyRef: z.object({ name: z.string(), key: z.string() }).optional(),
                    })
                    .optional(),
                }),
              )
              .optional(),
            volumeMounts: z.array(z.object({ name: z.string() })).optional(),
          }),
        ),
        volumes: z.array(volume).optional(),
      }),
    }),
  }),
  status: z
    .object({
      readyReplicas: z.int().optional(),
      updatedReplicas: z.int().optional(),
      observedGeneration: z.int().optional(),
    })
    .optional(),
});
export type Deployment = z.infer<typeof deployment>;

const containerStatus = z.object({
  name: z.string(),
  ready: z.boolean(),
  state: z
    .object({
      waiting: z
        .object({ reason: z.string().optional(), message: z.string().optional() })
        .optional(),
      running: z.object({}).optional(),
      terminated: z.object({ exitCode: z.int() }).optional(),
    })
    .optional(),
  restartCount: z.int().optional(),
});
export type ContainerStatus = z.infer<typeof containerStatus>;
export const pod = z.object({
  metadata: z.object({
    name: z.string(),
    uid: z.string(),
    ownerReferences: z.array(z.object({ uid: z.string() })).optional(),
    labels,
    deletionTimestamp: z.string().optional(),
  }),
  spec: z.object({ nodeName: z.string().optional() }).optional(),
  status: z
    .object({
      phase: z.string().optional(),
      podIP: z.string().optional(),
      containerStatuses: z.array(containerStatus).optional(),
      initContainerStatuses: z.array(containerStatus).optional(),
      conditions,
    })
    .optional(),
});
export type Pod = z.infer<typeof pod>;

/** One that this program started, or one with the same name. */
export const job = z.object({
  metadata: z.object({
    name: z.string(),
    uid: z.string(),
    creationTimestamp: z.string().optional(),
    annotations: labels,
    labels,
  }),
});
export type Job = z.infer<typeof job>;
/** One of the chart's own. */
export const jobSeen = z.object({
  metadata: z.object({ name: z.string(), labels }),
  status: z.object({ conditions }).optional(),
});
export type JobSeen = z.infer<typeof jobSeen>;
/** Its pod is used as it is, so nothing of it is left out here. */
export const cronJob = z.object({
  metadata: z.object({ labels }),
  spec: z.object({
    jobTemplate: z.object({
      metadata: z.object({ labels }).optional(),
      spec: z.looseObject({}),
    }),
  }),
});
export type CronJob = z.infer<typeof cronJob>;

/** What cert-manager says about a certificate that it renews. */
export const issued = z.object({
  metadata: z.object({ labels }),
  spec: z.object({ secretName: z.string().optional(), isCA: z.boolean().optional() }),
  status: z
    .object({
      renewalTime: z.string().optional(),
      failedIssuanceAttempts: z.int().optional(),
      conditions,
    })
    .optional(),
});
export type Issued = z.infer<typeof issued>;

export const event = z.object({
  reason: z.string().optional(),
  message: z.string().optional(),
  involvedObject: z.object({ name: z.string().optional() }).optional(),
});
export const service = z.object({
  spec: z.object({ type: z.string().optional() }).optional(),
  status: z
    .object({
      loadBalancer: z.object({ ingress: z.array(z.object({})).optional() }).optional(),
    })
    .optional(),
});

export const configMap = z.object({
  metadata: z.object({ labels }),
  data: z.record(z.string(), z.string()).optional(),
});
/** The settings in it, as far as this program uses them by name. The services check the rest. */
export const installedIam = z.looseObject({
  policyVersion: z.unknown().optional(),
  clients: z
    .array(
      z.looseObject({
        clientId: z.string(),
        serviceIdentity: z.string(),
        state: z.enum(APPLICATION_STATES).optional(),
      }),
    )
    .optional(),
});
export type InstalledIam = z.infer<typeof installedIam>;

export const versions = z.object({ serverVersion: z.object({ gitVersion: z.string() }) });
export const interfaces = z.object({
  groups: z.array(
    z.object({ name: z.string(), versions: z.array(z.object({ version: z.string() })) }),
  ),
});
export const issuerClient = z.object({ client_id: z.string() });
export const issuerClients = z.object({ items: z.array(issuerClient), is_last_page: z.boolean() });
