import { useEffect, useRef } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import i18next from 'i18next';
import type { z } from 'zod';

import { keys } from '@/api/queryKeys';
import { HttpUtil, type Msg } from '@/utils';
import {
  CapabilitiesSchema,
  FingerprintSchema,
  JobListSchema,
  ProvisionJobSchema,
  type ProvisionJob,
  type ProvisionTarget,
} from '@/schemas/provision';

const base = '/panel/api/nodes/provision';
const json = { silent: true, timeout: 18000, headers: { 'Content-Type': 'application/json' } };
const historyKey = keys.provision.jobs();

function response<T>(message: Msg, schema: z.ZodType<T>): T {
  const parsed = schema.safeParse(message?.obj);
  if (!message?.success || !parsed.success) {
    throw new Error(message?.msg || i18next.t('pages.nodes.provision.unavailable'));
  }
  return parsed.data;
}

export function useProvisionCapabilities() {
  return useQuery({
    queryKey: keys.provision.capabilities(),
    queryFn: async ({ signal }) =>
      response(
        await HttpUtil.get(base + '/capabilities', undefined, { silent: true, signal }),
        CapabilitiesSchema,
      ),
    retry: false,
  });
}

export function useFingerprint() {
  return useMutation({
    mutationFn: async (target: Pick<ProvisionTarget, 'domain' | 'address'>) =>
      response(await HttpUtil.post(base + '/fingerprint', target, json), FingerprintSchema)
        .fingerprint,
  });
}

function inProgress(job: ProvisionJob) {
  return job.status === 'queued' || job.status === 'running';
}

export function useProvisionHistory(open: boolean, onPublished: () => void) {
  const client = useQueryClient();
  const history = useQuery({
    queryKey: historyKey,
    queryFn: async ({ signal }) =>
      response(
        await HttpUtil.get(base + '/jobs', undefined, { silent: true, signal }),
        JobListSchema,
      ).jobs,
    enabled: (query) => open || !!query.state.data?.some(inProgress),
    refetchInterval: (query) =>
      query.state.data?.some(inProgress) && !query.state.error ? 2500 : false,
    retry: 1,
  });

  const previous = useRef<ProvisionJob[] | undefined>(undefined);
  useEffect(() => {
    if (!history.data) return;
    const before = previous.current;
    previous.current = history.data;
    if (
      before &&
      history.data.some(
        (job) =>
          job.status === 'succeeded' &&
          !before.some((old) => old.id === job.id && old.status === 'succeeded'),
      )
    ) {
      onPublished();
    }
  }, [history.data, onPublished]);

  const submit = useMutation({
    mutationFn: async (target: ProvisionTarget | string) => {
      const message =
        typeof target === 'string'
          ? await HttpUtil.post(base + '/jobs/' + target + '/retry', {}, json)
          : await HttpUtil.post(base + '/jobs', target, json);
      return response(message, ProvisionJobSchema);
    },
    onError: () => {
      // The server might have accepted a job before a connection dropped.
      void client.invalidateQueries({ queryKey: historyKey });
    },
    onSuccess: async (job) => {
      await client.cancelQueries({ queryKey: historyKey });
      client.setQueryData<ProvisionJob[]>(historyKey, (jobs = []) => [
        job,
        ...jobs.filter((old) => old.id !== job.id),
      ]);
      if (job.status === 'succeeded' && !previous.current) onPublished();
    },
  });
  return { history, submit };
}
