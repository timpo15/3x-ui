import { useState } from 'react';
import { useTranslation } from 'react-i18next';
import { FormProvider, useForm, useWatch } from 'react-hook-form';
import {
  Alert,
  Button,
  Card,
  Checkbox,
  Col,
  Empty,
  Flex,
  Form,
  Input,
  Modal,
  Row,
  Select,
  Spin,
  Tabs,
  Tag,
  Typography,
} from 'antd';

import { useFingerprint, useProvisionHistory } from '@/api/queries/useProvision';
import { FormField, rhfZodValidate } from '@/components/form/rhf';
import {
  ProvisionTargetSchema,
  type ProvisionTarget,
  type ProvisionCapabilities,
  type ProvisionJob,
} from '@/schemas/provision';

interface ProvisionModalProps {
  open: boolean;
  capabilities: ProvisionCapabilities;
  onClose: () => void;
  onPublished: () => void;
}

const fields = ProvisionTargetSchema.shape;
const profiles = {
  'xhttp-caddy': 'XHTTP + Caddy · packet-up',
  'reality-vision': 'TCP + REALITY + Vision',
};

function JobRow({ job, onRetry, busy }: { job: ProvisionJob; onRetry: () => void; busy: boolean }) {
  const { t } = useTranslation();
  const failed = job.status === 'failed';
  const done = job.status === 'succeeded';
  const phase = t('pages.nodes.provision.' + job.phase);
  return (
    <Card size="small">
      <Flex vertical gap="small">
        <Flex justify="space-between" align="center" wrap gap="small">
          <Typography.Text strong>{job.name}</Typography.Text>
          <Tag color={failed ? 'error' : done ? 'success' : 'processing'}>
            {failed ? t('fail') + ' · ' + phase : phase}
          </Tag>
        </Flex>
        <Typography.Text dir="ltr">
          {job.domain} · {job.address}
        </Typography.Text>
        <Typography.Text type="secondary">
          {profiles[job.profile]} · {new Date(job.updated_at * 1000).toLocaleString()}
        </Typography.Text>
        {done && (
          <Typography.Text type={job.subscription === 'verified' ? 'success' : 'warning'}>
            {t('pages.nodes.provision.' + job.subscription)}
          </Typography.Text>
        )}
        {failed && (
          <Flex wrap align="center" justify="space-between" gap="small">
            <Typography.Text type="danger">{job.error}</Typography.Text>
            <Button disabled={busy} onClick={onRetry}>
              {t('pages.nodes.provision.retry')}
            </Button>
          </Flex>
        )}
      </Flex>
    </Card>
  );
}

export default function ProvisionModal({
  open,
  capabilities,
  onClose,
  onPublished,
}: ProvisionModalProps) {
  const { t } = useTranslation();
  const [tab, setTab] = useState('install');
  const [confirmed, setConfirmed] = useState(false);
  const methods = useForm<ProvisionTarget>({
    mode: 'onBlur',
    defaultValues: { name: '', domain: '', address: '', profile: 'xhttp-caddy', fingerprint: '' },
  });
  const [pin, profile] = useWatch({ control: methods.control, name: ['fingerprint', 'profile'] });
  const scan = useFingerprint();
  const { history, submit } = useProvisionHistory(open, onPublished);
  const busy = submit.isPending || scan.isPending;
  const validPin = fields.fingerprint.safeParse(pin).success;
  const canInstall = !busy && confirmed && validPin && capabilities.profiles[profile];

  function clearVerification() {
    methods.resetField('fingerprint');
    setConfirmed(false);
    scan.reset();
  }

  async function fetchFingerprint() {
    if (busy || !(await methods.trigger(['address', 'domain']))) return;
    clearVerification();
    const { address, domain } = methods.getValues();
    scan.mutate(
      { address: address.trim(), domain: domain.trim().toLowerCase() },
      {
        onSuccess: (fingerprint) =>
          methods.setValue('fingerprint', fingerprint, { shouldValidate: true }),
      },
    );
  }

  const install = methods.handleSubmit((values) => {
    if (!canInstall) return;
    submit.mutate(ProvisionTargetSchema.parse(values), {
      onSuccess: () => {
        methods.reset();
        setConfirmed(false);
        setTab('history');
      },
    });
  });

  const form = (
    <FormProvider {...methods}>
      <Form layout="vertical" disabled={busy} onFinish={install} autoComplete="off">
        {capabilities.public_key && (
          <>
            <Typography.Text>{t('pages.nodes.provision.publicKey')}</Typography.Text>
            <Typography.Paragraph dir="ltr" code copyable>
              {capabilities.public_key}
            </Typography.Paragraph>
          </>
        )}
        <Row gutter={12}>
          <Col xs={24} sm={10}>
            <FormField
              name="name"
              label={t('pages.nodes.name')}
              onAfterChange={() => setConfirmed(false)}
              rules={{ validate: rhfZodValidate(fields.name) }}
            >
              <Input dir="ltr" placeholder="oslo-01" maxLength={40} />
            </FormField>
          </Col>
          <Col xs={24} sm={14}>
            <FormField
              name="profile"
              label={t('pages.settings.profile')}
              onAfterChange={() => setConfirmed(false)}
              extra={!capabilities.profiles['reality-vision'] && t('pages.nodes.provision.vision')}
            >
              <Select
                options={Object.entries(profiles).map(([value, label]) => ({
                  value,
                  label,
                  disabled: !capabilities.profiles[value as keyof typeof profiles],
                }))}
              />
            </FormField>
          </Col>
          <Col xs={24} sm={10}>
            <FormField
              name="address"
              label={t('pages.nodes.provision.ip')}
              rules={{ validate: rhfZodValidate(fields.address) }}
              onAfterChange={clearVerification}
            >
              <Input dir="ltr" placeholder="203.0.113.15" maxLength={45} />
            </FormField>
          </Col>
          <Col xs={24} sm={14}>
            <FormField
              name="domain"
              label={t('domainName')}
              rules={{ validate: rhfZodValidate(fields.domain) }}
              onAfterChange={clearVerification}
            >
              <Input dir="ltr" placeholder="oslo.example.net" maxLength={253} />
            </FormField>
          </Col>
        </Row>
        <FormField
          name="fingerprint"
          label={t('pages.nodes.provision.pin')}
          rules={{ validate: rhfZodValidate(fields.fingerprint) }}
          onAfterChange={() => {
            setConfirmed(false);
            scan.reset();
          }}
        >
          <Input.TextArea
            dir="ltr"
            autoSize={{ minRows: 1, maxRows: 3 }}
            spellCheck={false}
            placeholder="SHA256:…"
          />
        </FormField>
        <Flex vertical gap="small">
          <Flex vertical align="start" gap="small">
            <Button loading={scan.isPending} onClick={fetchFingerprint}>
              {t('pages.nodes.provision.fetch')}
            </Button>
            <Typography.Text type="secondary">{t('pages.nodes.provision.compare')}</Typography.Text>
            <Typography.Text dir="ltr" code copyable>
              ssh-keygen -l -E sha256 -f /etc/ssh/ssh_host_ed25519_key.pub
            </Typography.Text>
          </Flex>
          {scan.error && <Alert showIcon type="error" title={scan.error.message} />}
          <Checkbox
            checked={confirmed}
            disabled={busy || !validPin}
            onChange={(event) => setConfirmed(event.target.checked)}
          >
            {t('pages.nodes.provision.confirm')}
          </Checkbox>
          <Button
            type="primary"
            htmlType="submit"
            loading={submit.isPending}
            disabled={!canInstall}
          >
            {t('pages.nodes.provision.submit')}
          </Button>
        </Flex>
      </Form>
    </FormProvider>
  );

  const jobs = (
    <Flex vertical gap="small">
      <Flex justify="end">
        <Button
          size="small"
          loading={history.isFetching ? { delay: 300 } : false}
          onClick={() => history.refetch()}
        >
          {t('refresh')}
        </Button>
      </Flex>
      {history.error && <Alert showIcon type="error" title={history.error.message} />}
      {history.isLoading && <Spin />}
      {!history.error && history.data?.length === 0 && <Empty description={t('noData')} />}
      {history.data?.map((job) => (
        <JobRow
          key={job.id}
          job={job}
          busy={busy || !capabilities.profiles[job.profile]}
          onRetry={() => submit.mutate(job.id)}
        />
      ))}
    </Flex>
  );

  return (
    <Modal
      open={open}
      title={t('pages.nodes.provision.open')}
      width={650}
      footer={null}
      destroyOnHidden
      onCancel={() => {
        setConfirmed(false);
        onClose();
      }}
    >
      {submit.error && <Alert showIcon type="error" title={submit.error.message} />}
      <Tabs
        activeKey={tab}
        onChange={setTab}
        items={[
          { key: 'install', label: t('install'), children: form },
          { key: 'history', label: t('pages.nodes.provision.history'), children: jobs },
        ]}
      />
    </Modal>
  );
}
