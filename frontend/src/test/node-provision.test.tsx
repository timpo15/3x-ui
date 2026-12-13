import { fireEvent, screen, waitFor } from '@testing-library/react';
import { MemoryRouter } from 'react-router';
import { describe, expect, it, vi } from 'vitest';

import NodesPage from '@/pages/nodes/NodesPage';
import ProvisionModal from '@/pages/nodes/ProvisionModal';
import { HttpUtil, Msg } from '@/utils';
import { chooseSelectOption, renderWithProviders } from './test-utils';

const fingerprint = 'SHA256:' + 'A'.repeat(43);
const target = {
  name: 'oslo-01',
  domain: 'oslo.example.net',
  address: '203.0.113.15',
  profile: 'xhttp-caddy',
};
const job = {
  ...target,
  id: 'b'.repeat(32),
  status: 'failed',
  phase: 'https',
  subscription: 'not_checked',
  error: 'Certificate pending',
  attempt: 1,
  created_at: 1700000000,
  updated_at: 1700000100,
};

function openModal() {
  const onPublished = vi.fn();
  renderWithProviders(
    <ProvisionModal
      open
      capabilities={{
        enabled: true,
        profiles: { 'xhttp-caddy': true, 'reality-vision': false },
        public_key: '',
      }}
      onClose={() => {}}
      onPublished={onPublished}
    />,
  );
  return onPublished;
}

function enterTarget() {
  fireEvent.change(screen.getByLabelText('Name'), { target: { value: target.name } });
  fireEvent.change(screen.getByLabelText('Domain Name'), { target: { value: target.domain } });
  fireEvent.change(screen.getByLabelText('Public IP'), { target: { value: target.address } });
}

describe('VPS installation', () => {
  it.each([false, true])(
    'preserves manual node setup when the installer is disabled or fails (offline = %s)',
    async (offline) => {
      vi.mocked(HttpUtil.get)
        .mockClear()
        .mockImplementation(async (url) => {
          if (url.endsWith('/provision/capabilities'))
            return new Msg(!offline, '', offline ? null : { enabled: false });
          return new Msg(true, '', []);
        });
      renderWithProviders(
        <MemoryRouter>
          <NodesPage />
        </MemoryRouter>,
      );
      expect(await screen.findByText('Add Node')).toBeTruthy();
      expect(screen.queryByText('Install on VPS')).toBeNull();
      if (offline)
        expect(await screen.findByText('The VPS installer is unavailable.')).toBeTruthy();
      else expect(screen.queryByText('The VPS installer is unavailable.')).toBeNull();
      expect(
        vi.mocked(HttpUtil.get).mock.calls.some(([url]) => url.endsWith('/provision/jobs')),
      ).toBe(false);
    },
  );

  it('discards the verified SSH fingerprint when the target changes', async () => {
    vi.mocked(HttpUtil.get).mockResolvedValue(new Msg(true, '', { jobs: [] }));
    vi.mocked(HttpUtil.post).mockResolvedValue(new Msg(true, '', { fingerprint }));
    openModal();
    enterTarget();
    fireEvent.click(screen.getByRole('button', { name: 'Fetch fingerprint' }));
    const field = await screen.findByDisplayValue(fingerprint);
    expect(vi.mocked(HttpUtil.post).mock.lastCall?.[1]).toEqual({
      domain: target.domain,
      address: target.address,
    });
    const confirm = screen.getByRole('checkbox');
    const install = screen.getByRole('button', { name: 'Install and connect' });
    expect(install).toHaveProperty('disabled', true);
    fireEvent.click(confirm);
    expect(install).toHaveProperty('disabled', false);
    fireEvent.change(screen.getByLabelText('Public IP'), { target: { value: '203.0.113.16' } });
    expect(field).toHaveProperty('value', '');
    expect(confirm).toHaveProperty('checked', false);
    expect(install).toHaveProperty('disabled', true);
  });

  it('uses the enabled profiles and public key returned by the master', async () => {
    vi.mocked(HttpUtil.get).mockImplementation(async (url) => {
      if (url.endsWith('/provision/capabilities'))
        return new Msg(true, '', {
          enabled: true,
          profiles: { 'xhttp-caddy': true, 'reality-vision': true },
          public_key: 'ssh-ed25519 TEST_PUBLIC_KEY',
        });
      if (url.endsWith('/provision/jobs')) return new Msg(true, '', { jobs: [] });
      return new Msg(true, '', []);
    });
    vi.mocked(HttpUtil.post).mockResolvedValue(
      new Msg(true, '', {
        ...job,
        profile: 'reality-vision',
        error: '',
        phase: 'ssh',
        status: 'running',
      }),
    );
    renderWithProviders(
      <MemoryRouter>
        <NodesPage />
      </MemoryRouter>,
    );
    fireEvent.click(await screen.findByText('Install on VPS'));
    expect(await screen.findByText('ssh-ed25519 TEST_PUBLIC_KEY')).toBeTruthy();
    expect(screen.getByText('XHTTP + Caddy · packet-up')).toBeTruthy();
    enterTarget();
    chooseSelectOption(screen.getByLabelText('Profile').id, 'TCP + REALITY + Vision');
    fireEvent.change(screen.getByLabelText('SSH fingerprint (ED25519)'), {
      target: { value: fingerprint },
    });
    fireEvent.click(screen.getByRole('checkbox'));
    fireEvent.click(screen.getByRole('button', { name: 'Install and connect' }));
    expect(await screen.findByText('Checking SSH and DNS')).toBeTruthy();
    expect(vi.mocked(HttpUtil.post).mock.lastCall?.[1]).toEqual({
      ...target,
      profile: 'reality-vision',
      fingerprint,
    });
  });

  it('submits once on double click and retains a recoverable form on server error', async () => {
    vi.mocked(HttpUtil.get).mockResolvedValue(new Msg(true, '', { jobs: [] }));
    vi.mocked(HttpUtil.post).mockClear().mockResolvedValue(new Msg(false, 'DNS mismatch'));
    openModal();
    enterTarget();
    fireEvent.change(screen.getByLabelText('SSH fingerprint (ED25519)'), {
      target: { value: fingerprint },
    });
    fireEvent.click(screen.getByRole('checkbox'));
    const install = screen.getByRole('button', { name: 'Install and connect' });
    fireEvent.click(install);
    fireEvent.click(install);
    expect(await screen.findByText('DNS mismatch')).toBeTruthy();
    expect(HttpUtil.post).toHaveBeenCalledTimes(1);
    expect(install).toHaveProperty('disabled', false);
    expect(screen.getByDisplayValue(fingerprint)).toBeTruthy();
  });

  it('allows a manually verified fingerprint and separates publication from Hiddify verification', async () => {
    const complete = {
      ...job,
      status: 'succeeded',
      phase: 'done',
      subscription: 'unverified',
      error: '',
    };
    vi.mocked(HttpUtil.get).mockResolvedValue(new Msg(true, '', { jobs: [] }));
    vi.mocked(HttpUtil.post).mockResolvedValue(new Msg(true, '', complete));
    const onPublished = openModal();
    enterTarget();
    fireEvent.change(screen.getByLabelText('SSH fingerprint (ED25519)'), {
      target: { value: fingerprint },
    });
    fireEvent.click(screen.getByRole('checkbox'));
    fireEvent.click(screen.getByRole('button', { name: 'Install and connect' }));
    expect(await screen.findByText('Published to 3x-ui')).toBeTruthy();
    expect(screen.getByText('Node not confirmed in the Hiddify response.')).toBeTruthy();
    expect(onPublished).toHaveBeenCalledTimes(1);
    expect(vi.mocked(HttpUtil.post).mock.lastCall?.[1]).toEqual({ ...target, fingerprint });
  });

  it('retries the existing failed job, replacing stale diagnostics with its new phase', async () => {
    vi.mocked(HttpUtil.get).mockResolvedValue(new Msg(true, '', { jobs: [job] }));
    vi.mocked(HttpUtil.post).mockResolvedValue(
      new Msg(true, '', { ...job, status: 'queued', phase: 'queued', error: '' }),
    );
    const onPublished = openModal();
    fireEvent.click(screen.getByRole('tab', { name: 'Installations' }));
    expect(await screen.findByText(job.error)).toBeTruthy();
    fireEvent.click(screen.getByRole('button', { name: 'Retry' }));
    await waitFor(() => expect(screen.queryByText(job.error)).toBeNull());
    expect(screen.getByText('Queued')).toBeTruthy();
    expect(vi.mocked(HttpUtil.post).mock.lastCall?.[0]).toBe(
      '/panel/api/nodes/provision/jobs/' + job.id + '/retry',
    );
    vi.mocked(HttpUtil.get).mockResolvedValue(
      new Msg(true, '', {
        jobs: [{ ...job, phase: 'done', status: 'succeeded', subscription: 'verified', error: '' }],
      }),
    );
    fireEvent.click(await screen.findByRole('button', { name: 'Refresh' }));
    expect(await screen.findByText('Node found in the Hiddify response.')).toBeTruthy();
    await waitFor(() => expect(onPublished).toHaveBeenCalledTimes(1));
  });
});
