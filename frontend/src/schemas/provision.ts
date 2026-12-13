import { z } from 'zod';

const profile = z.enum(['xhttp-caddy', 'reality-vision']);
const fingerprint = z
  .string()
  .trim()
  .regex(/^SHA256:[A-Za-z0-9+/]{43}$/, 'pages.nodes.provision.invalidPin');
const ip = z.union([z.ipv4(), z.ipv6()]);

export const ProvisionTargetSchema = z.object({
  name: z
    .string()
    .trim()
    .toLowerCase()
    .regex(/^[a-z0-9][a-z0-9-]{0,39}$/, 'pages.nodes.provision.invalidName'),
  address: z
    .string()
    .trim()
    .refine((value) => ip.safeParse(value).success, 'pages.nodes.provision.invalidIp'),
  domain: z
    .string()
    .trim()
    .toLowerCase()
    .refine(
      (value) =>
        value.includes('.') &&
        z.hostname().safeParse(value).success &&
        !ip.safeParse(value).success,
      'pages.nodes.provision.invalidDomain',
    ),
  profile,
  fingerprint,
});
export type ProvisionTarget = z.infer<typeof ProvisionTargetSchema>;

export const FingerprintSchema = z.object({ fingerprint });
export const CapabilitiesSchema = z.discriminatedUnion('enabled', [
  z.object({ enabled: z.literal(false) }),
  z.object({
    enabled: z.literal(true),
    profiles: z.object({ 'xhttp-caddy': z.boolean(), 'reality-vision': z.boolean() }),
    public_key: z.string().optional(),
  }),
]);
export type ProvisionCapabilities = Extract<z.infer<typeof CapabilitiesSchema>, { enabled: true }>;

export const ProvisionJobSchema = z.object({
  id: z.string().regex(/^[a-f0-9]{32}$/),
  name: z.string(),
  address: z.string(),
  domain: z.string(),
  profile,
  status: z.enum(['queued', 'running', 'succeeded', 'failed']),
  phase: z.enum([
    'queued',
    'ssh',
    'preflight',
    'install',
    'https',
    'publish',
    'verify',
    'subscription',
    'done',
  ]),
  error: z.string(),
  subscription: z.enum(['verified', 'unverified', 'not_checked']),
  attempt: z.number(),
  created_at: z.number(),
  updated_at: z.number(),
});
export type ProvisionJob = z.infer<typeof ProvisionJobSchema>;
export const JobListSchema = z.object({ jobs: z.array(ProvisionJobSchema) });
