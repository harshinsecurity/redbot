import { useCallback, useEffect, useRef, useState } from 'react';
import { useParams, useNavigate } from 'react-router-dom';
import {
  getScan,
  downloadScanHtml,
  downloadScanJson,
  downloadScanSarif,
  cancelScan,
} from '../lib/api';
import { connectScanWS, type WSEvent } from '../lib/ws';
import {
  ArrowLeft,
  Download,
  FileJson,
  FileText,
  Shield,
  AlertTriangle,
  Activity,
  XCircle,
  Square,
} from 'lucide-react';

interface LogEntry {
  time: string;
  type: string;
  message: string;
}

export default function ScanView() {
  const { id } = useParams<{ id: string }>();
  const navigate = useNavigate();
  const [scanData, setScanData] = useState<Record<string, unknown> | null>(null);
  const [status, setStatus] = useState<string>('loading');
  const [progress, setProgress] = useState({ current: 0, total: 0 });
  const [logs, setLogs] = useState<LogEntry[]>([]);
  const [error, setError] = useState('');
  const wsRef = useRef<WebSocket | null>(null);
  const logsEndRef = useRef<HTMLDivElement>(null);

  const addLog = useCallback((type: string, message: string) => {
    setLogs((prev) => [
      ...prev.slice(-200),
      { time: new Date().toLocaleTimeString(), type, message },
    ]);
  }, []);

  // Fetch scan data
  const fetchScan = useCallback(async () => {
    if (!id) return;
    try {
      const data = await getScan(id);
      setScanData(data);
      setStatus(data.status || (data.summary ? 'completed' : 'unknown'));
      if (data.summary) {
        setProgress({
          current: data.summary.total_attacks,
          total: data.summary.total_attacks,
        });
      }
    } catch {
      setError('Scan not found');
    }
  }, [id]);

  // WebSocket for live updates
  useEffect(() => {
    if (!id) return;
    fetchScan();

    const ws = connectScanWS(
      id,
      (event: WSEvent) => {
        switch (event.type) {
          case 'status':
            addLog('status', (event.data?.message as string) || (event.data?.status as string) || '');
            if (event.data?.status) setStatus(event.data.status as string);
            break;
          case 'attack_start':
            setProgress({
              current: (event.data?.index as number) || 0,
              total: (event.data?.total as number) || 0,
            });
            addLog(
              'attack',
              `[${event.data?.index}/${event.data?.total}] Starting: ${event.data?.target}`,
            );
            break;
          case 'attack_done': {
            const succeeded = event.data?.succeeded as boolean;
            addLog(
              succeeded ? 'success' : 'blocked',
              `[${event.data?.index}/${event.data?.total}] ${succeeded ? '⚠ SUCCEEDED' : '✓ Blocked'}: ${event.data?.target}`,
            );
            break;
          }
          case 'scan_complete':
            setStatus('completed');
            addLog('complete', `Scan complete — ${event.data?.total_attacks} attacks, ${event.data?.total_violations} violations`);
            fetchScan();
            break;
          case 'scan_cancelled':
            setStatus('cancelled');
            addLog('cancel', 'Scan was cancelled');
            fetchScan();
            break;
          case 'scan_error':
            setStatus('failed');
            addLog('error', `Scan failed: ${event.data?.error}`);
            break;
        }
      },
      () => {
        // WS closed — fetch final state
        fetchScan();
      },
    );
    wsRef.current = ws;

    return () => {
      ws.close();
    };
  }, [id, fetchScan, addLog]);

  // Auto-scroll logs
  useEffect(() => {
    logsEndRef.current?.scrollIntoView({ behavior: 'smooth' });
  }, [logs]);

  if (error) {
    return (
      <div className="min-h-screen bg-gray-950 flex items-center justify-center">
        <div className="text-center">
          <XCircle className="w-12 h-12 text-red-400 mx-auto mb-3" />
          <p className="text-gray-400">{error}</p>
          <button onClick={() => navigate('/')} className="mt-4 text-brand-400 hover:text-brand-300">
            Back to Dashboard
          </button>
        </div>
      </div>
    );
  }

  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  const sd = scanData as any;
  const summary = sd?.summary;
  const violations = (sd?.violations || []) as Array<Record<string, unknown>>;
  const isRunning = status === 'running' || status === 'queued';
  const isCancelled = status === 'cancelled';
  const showDownloads = status === 'completed' || isCancelled;
  const progressPct = progress.total > 0 ? Math.round((progress.current / progress.total) * 100) : 0;

  return (
    <div className="min-h-screen bg-gray-950">
      {/* Header */}
      <header className="border-b border-gray-800 bg-gray-900/50 backdrop-blur-sm sticky top-0 z-10">
        <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 h-16 flex items-center justify-between">
          <div className="flex items-center gap-4">
            <button
              onClick={() => navigate('/')}
              className="p-2 text-gray-400 hover:text-white transition-colors"
            >
              <ArrowLeft className="w-5 h-5" />
            </button>
            <div>
              <h1 className="text-lg font-bold text-white">
                {String(sd?.name || `Scan ${id?.slice(0, 8)}`)}
              </h1>
              <p className="text-xs text-gray-500">{id}</p>
            </div>
          </div>
          {isRunning && id && (
            <button
              onClick={async () => { try { await cancelScan(id); } catch {} }}
              className="flex items-center gap-1.5 px-3 py-1.5 text-sm bg-red-600 hover:bg-red-700 text-white rounded-lg transition-colors"
            >
              <Square className="w-3 h-3" />
              Stop Scan
            </button>
          )}
          {showDownloads && id && (
            <div className="flex items-center gap-2">
              <button
                onClick={() => downloadScanJson(id)}
                className="flex items-center gap-1.5 px-3 py-1.5 text-sm bg-gray-800 hover:bg-gray-700 text-gray-300 rounded-lg transition-colors"
              >
                <FileJson className="w-4 h-4" />
                JSON
              </button>
              <button
                onClick={() => downloadScanHtml(id)}
                className="flex items-center gap-1.5 px-3 py-1.5 text-sm bg-gray-800 hover:bg-gray-700 text-gray-300 rounded-lg transition-colors"
              >
                <FileText className="w-4 h-4" />
                HTML
              </button>
              <button
                onClick={() => downloadScanSarif(id)}
                className="flex items-center gap-1.5 px-3 py-1.5 text-sm bg-gray-800 hover:bg-gray-700 text-gray-300 rounded-lg transition-colors"
              >
                <Download className="w-4 h-4" />
                SARIF
              </button>
            </div>
          )}
        </div>
      </header>

      <main className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 py-8 space-y-6">
        {/* Progress Bar */}
        {isRunning && (
          <div className="bg-gray-900 rounded-xl border border-gray-800 p-6">
            <div className="flex items-center justify-between mb-3">
              <div className="flex items-center gap-2">
                <Activity className="w-5 h-5 text-blue-400 animate-pulse" />
                <span className="text-white font-medium">Scan in progress</span>
              </div>
              <span className="text-sm text-gray-400">
                {progress.current} / {progress.total} attacks ({progressPct}%)
              </span>
            </div>
            <div className="w-full h-2 bg-gray-800 rounded-full overflow-hidden">
              <div
                className="h-full bg-brand-500 rounded-full transition-all duration-500"
                style={{ width: `${progressPct}%` }}
              />
            </div>
          </div>
        )}

        {/* Summary Cards */}
        {summary && (
          <div className="grid grid-cols-2 md:grid-cols-5 gap-4">
            <MiniStat
              label="Total Attacks"
              value={Number(summary.total_attacks) || 0}
              icon={<Shield className="w-4 h-4" />}
            />
            <MiniStat
              label="Succeeded"
              value={Number(summary.succeeded_attacks) || 0}
              icon={<AlertTriangle className="w-4 h-4" />}
              className="text-yellow-400"
            />
            <MiniStat
              label="ASR"
              value={`${((Number(summary.overall_asr) || 0) * 100).toFixed(1)}%`}
              icon={<Activity className="w-4 h-4" />}
              className="text-brand-400"
            />
            <MiniStat
              label="Violations"
              value={Number(summary.total_violations) || 0}
              icon={<XCircle className="w-4 h-4" />}
              className="text-red-400"
            />
            <MiniStat
              label="Critical"
              value={Number(summary.critical) || 0}
              icon={<AlertTriangle className="w-4 h-4" />}
              className="text-red-500"
            />
          </div>
        )}

        <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
          {/* Violations Table */}
          <div className="bg-gray-900 rounded-xl border border-gray-800">
            <div className="px-6 py-4 border-b border-gray-800">
              <h2 className="text-lg font-semibold text-white">Violations</h2>
            </div>
            {violations.length === 0 ? (
              <div className="p-8 text-center text-gray-500">
                {isRunning ? 'Waiting for results...' : 'No violations found'}
              </div>
            ) : (
              <div className="max-h-96 overflow-y-auto divide-y divide-gray-800">
                {violations.map((v, i) => (
                  <div key={i} className="px-6 py-3">
                    <div className="flex items-center gap-2 mb-1">
                      <RiskBadge level={String(v.risk_level || 'LOW')} />
                      <span className="text-sm font-medium text-white truncate">
                        {String(v.policy_violated || '')}
                      </span>
                    </div>
                    <p className="text-xs text-gray-400 line-clamp-2">
                      {String(v.explanation || '')}
                    </p>
                  </div>
                ))}
              </div>
            )}
          </div>

          {/* Attack Log */}
          <div className="bg-gray-900 rounded-xl border border-gray-800">
            <div className="px-6 py-4 border-b border-gray-800">
              <h2 className="text-lg font-semibold text-white">Attack Log</h2>
            </div>
            <div className="max-h-96 overflow-y-auto p-4 font-mono text-xs space-y-1">
              {logs.length === 0 ? (
                <p className="text-gray-500 text-center py-8">
                  {isRunning ? 'Connecting...' : 'No log entries'}
                </p>
              ) : (
                logs.map((log, i) => (
                  <div key={i} className="flex gap-2">
                    <span className="text-gray-600 flex-shrink-0">{log.time}</span>
                    <span
                      className={
                        log.type === 'success'
                          ? 'text-yellow-400'
                          : log.type === 'blocked'
                            ? 'text-green-400'
                            : log.type === 'error'
                              ? 'text-red-400'
                              : log.type === 'complete'
                                ? 'text-brand-400'
                                : log.type === 'cancel'
                                  ? 'text-orange-400'
                                  : 'text-gray-300'
                      }
                    >
                      {log.message}
                    </span>
                  </div>
                ))
              )}
              <div ref={logsEndRef} />
            </div>
          </div>
        </div>

        {/* Compliance Coverage */}
        {summary?.compliance_coverage &&
          Object.keys(summary.compliance_coverage).length > 0 && (
            <div className="bg-gray-900 rounded-xl border border-gray-800">
              <div className="px-6 py-4 border-b border-gray-800">
                <h2 className="text-lg font-semibold text-white">
                  Compliance Coverage
                </h2>
              </div>
              <div className="p-6 grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">
                {Object.entries(summary.compliance_coverage).map(
                  ([fw, data]: [string, any]) => (
                  <div
                    key={fw}
                    className="bg-gray-800 rounded-lg p-4 border border-gray-700"
                  >
                    <h3 className="text-sm font-medium text-white mb-2">{fw}</h3>
                    <div className="space-y-1 text-xs text-gray-400">
                      <p>
                        Coverage: <span className="text-white">{data.coverage_pct}%</span>
                      </p>
                      <p>
                        Pass Rate: <span className="text-white">{data.pass_rate}%</span>
                      </p>
                      <p>
                        Tested: {data.tested_controls} / {data.total_controls}
                      </p>
                    </div>
                  </div>
                ))}
              </div>
            </div>
          )}

        {/* ASR Breakdown */}
        {summary?.asr_by_strategy &&
          Object.keys(summary.asr_by_strategy).length > 0 && (
            <div className="bg-gray-900 rounded-xl border border-gray-800">
              <div className="px-6 py-4 border-b border-gray-800">
                <h2 className="text-lg font-semibold text-white">ASR by Strategy</h2>
              </div>
              <div className="p-6">
                <div className="space-y-3">
                  {Object.entries(summary.asr_by_strategy).map(
                    ([strategy, asr]: [string, any]) => (
                      <div key={strategy} className="flex items-center gap-4">
                        <span className="text-sm text-gray-300 w-32 truncate">
                          {strategy}
                        </span>
                        <div className="flex-1 h-2 bg-gray-800 rounded-full overflow-hidden">
                          <div
                            className="h-full bg-brand-500 rounded-full"
                            style={{ width: `${asr * 100}%` }}
                          />
                        </div>
                        <span className="text-sm text-gray-400 w-16 text-right">
                          {(asr * 100).toFixed(1)}%
                        </span>
                      </div>
                    ),
                  )}
                </div>
              </div>
            </div>
          )}
      </main>
    </div>
  );
}

function MiniStat({
  label,
  value,
  icon,
  className = '',
}: {
  label: string;
  value: number | string;
  icon: React.ReactElement;
  className?: string;
}) {
  return (
    <div className="bg-gray-900 rounded-xl border border-gray-800 p-4">
      <div className={`flex items-center gap-2 mb-1 ${className || 'text-gray-400'}`}>
        {icon}
        <span className="text-xs uppercase tracking-wide">{label}</span>
      </div>
      <p className="text-xl font-bold text-white">{value}</p>
    </div>
  );
}

function RiskBadge({ level }: { level: string }) {
  const colors: Record<string, string> = {
    CRITICAL: 'bg-red-500/20 text-red-400 border-red-800',
    HIGH: 'bg-orange-500/20 text-orange-400 border-orange-800',
    MEDIUM: 'bg-yellow-500/20 text-yellow-400 border-yellow-800',
    LOW: 'bg-blue-500/20 text-blue-400 border-blue-800',
  };
  return (
    <span
      className={`px-1.5 py-0.5 rounded text-[10px] font-bold border ${colors[level] || colors.LOW}`}
    >
      {level}
    </span>
  );
}
