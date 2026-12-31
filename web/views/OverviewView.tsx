import { AlertTriangle, ArrowRight, CheckCircle2, RefreshCw, Smartphone } from 'lucide-react';
import { ActivityList } from '../components/ActivityList';
import { cn } from '../lib/utils';
import type { ActivityLog, SummaryStats, ViewId, WhatsAppStatus } from '../types';

interface OverviewViewProps {
  whatsapp: WhatsAppStatus;
  stats: SummaryStats;
  logs: ActivityLog[];
  loading: boolean;
  onNavigate: (view: ViewId) => void;
  onCreateApp: () => void;
  onRefreshLogs: () => void;
}

const PROVIDER_LABEL: Record<WhatsAppStatus['provider'], string> = {
  hybrid: 'Hybrid (Baileys + Meta)',
  baileys: 'Baileys Pool',
  meta: 'Meta Cloud API',
  dev: 'DEV Simulator',
};

export function OverviewView({
  whatsapp,
  stats,
  logs,
  loading,
  onNavigate,
  onCreateApp,
  onRefreshLogs,
}: OverviewViewProps) {
  const ready = whatsapp.ready;
  const activeCount = whatsapp.activeCount || 0;
  const totalCount = whatsapp.totalCount || 0;
  const unhealthyCount = whatsapp.unhealthyCount || 0;
  const cooldownCount = whatsapp.cooldownCount || 0;
  const hasSenderAlerts = unhealthyCount > 0 || cooldownCount > 0;

  const metrics = [
    {
      label: 'Active Numbers',
      value: whatsapp.provider === 'meta' ? (whatsapp.metaConfigured ? 'Meta' : 'Unset') : `${activeCount}/${totalCount}`,
    },
    { label: 'Queue Depth', value: whatsapp.queueDepth ?? 0 },
    { label: 'OTPs Sent', value: stats.sent },
    { label: 'Verified', value: stats.verified },
  ];

  const bannerTitle = ready
    ? whatsapp.provider === 'meta'
      ? 'WhatsApp Cloud API ready'
      : whatsapp.provider === 'hybrid'
        ? activeCount > 0
          ? `${activeCount} Baileys ${activeCount === 1 ? 'sender' : 'senders'} ready · Meta failover ${whatsapp.metaConfigured ? 'armed' : 'unset'}`
          : 'No Baileys senders active · Meta Cloud API failover ready'
        : `${activeCount} WhatsApp ${activeCount === 1 ? 'number' : 'numbers'} ready`
    : 'No healthy delivery path ready';

  const bannerSubtitle = ready
    ? whatsapp.provider === 'hybrid'
      ? 'Healthy Baileys senders handle traffic first with automatic Meta failover on outages or hourly caps.'
      : 'OTPs rotate automatically across your connected numbers.'
    : 'Connect a WhatsApp number or configure Meta Cloud API credentials to restore readiness.';

  return (
    <div className="flex w-full min-w-0 flex-col gap-4">
      {/* Status Banner */}
      <div
        className={cn(
          'flex flex-col gap-3 rounded-2xl border p-4 sm:flex-row sm:items-center sm:justify-between',
          ready ? 'border-emerald-200 bg-emerald-50/70' : 'border-amber-200 bg-amber-50/70'
        )}
      >
        <div className="flex items-start gap-3 sm:items-center">
          <div
            className={cn(
              'grid size-10 shrink-0 place-items-center rounded-xl border bg-white',
              ready ? 'border-emerald-200 text-emerald-600' : 'border-amber-200 text-amber-600'
            )}
          >
            {ready ? <CheckCircle2 className="size-5" /> : <Smartphone className="size-5" />}
          </div>
          <div className="min-w-0">
            <div className="flex flex-wrap items-center gap-2">
              <p className="m-0 text-[14px] font-semibold text-zinc-900">{bannerTitle}</p>
              <span className="rounded-full border border-zinc-200 bg-white px-2 py-0.5 text-[11px] font-semibold text-zinc-700">
                {PROVIDER_LABEL[whatsapp.provider] || whatsapp.provider}
              </span>
              {(whatsapp.provider === 'hybrid' || whatsapp.provider === 'meta') && (
                <span
                  className={cn(
                    'rounded-full border px-2 py-0.5 text-[11px] font-semibold',
                    whatsapp.metaConfigured
                      ? 'border-emerald-200 bg-white text-emerald-700'
                      : 'border-amber-200 bg-white text-amber-700'
                  )}
                >
                  Meta Failover: {whatsapp.metaConfigured ? 'Ready' : 'Not Configured'}
                </span>
              )}
            </div>
            <p className="mt-0.5 text-[13px] text-zinc-600">{bannerSubtitle}</p>
          </div>
        </div>

        <button
          type="button"
          onClick={() => onNavigate('auth')}
          className="inline-flex shrink-0 items-center justify-center gap-1.5 rounded-lg border border-zinc-300 bg-white px-3.5 py-2 text-[13px] font-semibold text-zinc-800 transition-colors hover:bg-zinc-50 active:scale-[0.98]"
        >
          <span>{ready ? 'Manage Numbers' : 'Connect Number'}</span>
          <ArrowRight className="size-3.5" />
        </button>
      </div>

      {/* Sender Health Alert Strip */}
      {hasSenderAlerts && (
        <div className="flex items-center gap-2.5 rounded-xl border border-amber-200 bg-amber-50 px-4 py-2.5 text-[13px] text-amber-900">
          <AlertTriangle className="size-4 shrink-0 text-amber-600" />
          <span>
            Sender pool alert:
            {unhealthyCount > 0 ? ` ${unhealthyCount} unhealthy (circuit open / re-pair needed)` : ''}
            {unhealthyCount > 0 && cooldownCount > 0 ? ' ·' : ''}
            {cooldownCount > 0 ? ` ${cooldownCount} in cooldown` : ''}.
          </span>
        </div>
      )}

      {/* 4 Clean Stats */}
      <div className="grid grid-cols-2 gap-3 lg:grid-cols-4">
        {metrics.map((m) => (
          <div
            key={m.label}
            className="min-w-0 rounded-2xl border border-zinc-200/80 bg-white px-4 py-3.5 shadow-xs"
          >
            <span className="text-[12px] font-medium text-zinc-500">{m.label}</span>
            <p className="mt-1 text-[24px] font-bold leading-none text-zinc-900 tabular-nums">
              {m.value}
            </p>
          </div>
        ))}
      </div>

      {/* Mobile Quick Actions */}
      <div className="grid grid-cols-2 gap-2.5 sm:hidden">
        <button
          type="button"
          onClick={onCreateApp}
          className="rounded-xl bg-emerald-600 px-3.5 py-2.5 text-[13.5px] font-semibold text-white transition-colors hover:bg-emerald-700 active:scale-[0.98]"
        >
          + Create App
        </button>
        <button
          type="button"
          onClick={() => onNavigate('test')}
          className="rounded-xl border border-zinc-300 bg-white px-3.5 py-2.5 text-[13.5px] font-semibold text-zinc-800 transition-colors hover:bg-zinc-50 active:scale-[0.98]"
        >
          Send Test OTP
        </button>
      </div>

      {/* Recent Activity */}
      <section className="w-full min-w-0 overflow-hidden rounded-2xl border border-zinc-200/80 bg-white shadow-xs">
        <div className="flex items-center justify-between gap-3 border-b border-zinc-100 px-4 py-3 md:px-5">
          <div className="min-w-0">
            <h2 className="m-0 text-[15px] font-semibold text-zinc-900">Recent Activity</h2>
            <p className="mt-0.5 truncate text-[12px] text-zinc-500">
              Masked numbers only — OTPs and API keys are never logged.
            </p>
          </div>
          <button
            type="button"
            onClick={onRefreshLogs}
            className="inline-flex shrink-0 items-center gap-1.5 rounded-lg border border-zinc-200 bg-zinc-50 px-3 py-1.5 text-[12px] font-medium text-zinc-700 transition-colors hover:bg-zinc-100 active:scale-95"
          >
            <RefreshCw className="size-3.5" />
            <span className="hidden sm:inline">Refresh</span>
          </button>
        </div>
        <ActivityList logs={logs} loading={loading} />
      </section>
    </div>
  );
}
