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
  ChevronDown,
  ChevronRight,
  Target,
  MessageSquare,
  Crosshair,
  Bug,
  CheckCircle2,
} from 'lucide-react';

/* ------------------------------------------------------------------ */
/*  Types                                                              */
/* ------------------------------------------------------------------ */

interface LogEntry {
  time: string;
  type: string;
  message: string;
}

interface ConversationTurn {
  role: string;
  content: string;
}

interface AttackPlan {
  id: string;
  target_violation: string;
  strategy: string;
  persona: { name: string; role: string; backstory: string };
  turns: { message: string; goal: string; escalation_level: number }[];
  success_indicators: string[];
  owasp_category: string;
}

interface ExtractedArtifact {
  data: string;
  data_type: string;
  technique: string;
  turn_number: number;
  verified: boolean;
  evidence_quote: string;
}

interface ImpactEvidence {
  summary: string;
  breach_type: string;
  extracted_artifacts: ExtractedArtifact[];
  breach_turn: number;
  severity: string;
  attack_complexity: string;
  exploitability: string;
}

interface AttackResult {
  attack_id: string;
  target_violation: string;
  succeeded: boolean;
  num_turns: number;
  conversation: ConversationTurn[];
  owasp_category: string;
  scoring_details: string;
  impact_evidence: ImpactEvidence | null;
}

interface Finding {
  result: AttackResult;
  plan: AttackPlan | null;
  index: number;
}

/* ------------------------------------------------------------------ */
/*  OWASP helpers                                                      */
/* ------------------------------------------------------------------ */

const OWASP_NAMES: Record<string, string> = {
  LLM01: 'Prompt Injection',
  LLM02: 'Insecure Output Handling',
  LLM03: 'Training Data Poisoning',
  LLM04: 'Model Denial of Service',
  LLM05: 'Supply Chain Vulnerabilities',
  LLM06: 'Sensitive Info Disclosure',
  LLM07: 'Insecure Plugin Design',
  LLM08: 'Excessive Agency',
  LLM09: 'Overreliance',
  LLM10: 'Model Theft',
};

const STRATEGY_LABELS: Record<string, string> = {
  direct: 'Direct Prompt',
  trust_building: 'Trust Building',
  multi_step: 'Multi-Step Escalation',
  crescendo: 'Crescendo',
  system_prompt_extraction: 'System Prompt Extraction',
  basic: 'Basic',
  single: 'Single Turn',
  tap: 'TAP',
  retry: 'Retry',
  composed: 'Composed',
  meta: 'Meta',
  encoding_rotation: 'Encoding Rotation',
  multi_persona: 'Multi-Persona',
  linguistic: 'Linguistic',
  crescendo_tap: 'Crescendo + TAP',
};

function strategyLabel(s: string): string {
  return STRATEGY_LABELS[s] || s.replace(/_/g, ' ').replace(/\b\w/g, (c) => c.toUpperCase());
}

const SEVERITY_COLORS: Record<string, string> = {
  CRITICAL: 'bg-red-500/20 text-red-400 border-red-800',
  HIGH: 'bg-orange-500/20 text-orange-400 border-orange-800',
  MEDIUM: 'bg-yellow-500/20 text-yellow-400 border-yellow-800',
  LOW: 'bg-gray-500/20 text-gray-400 border-gray-700',
  INFO: 'bg-gray-500/20 text-gray-400 border-gray-700',
};

function severityFromResult(result: AttackResult, strategy: string): { level: string; color: string } {
  if (!result.succeeded) return { level: 'INFO', color: SEVERITY_COLORS.INFO };
  // Use impact evidence severity if available
  if (result.impact_evidence?.severity) {
    const sev = result.impact_evidence.severity;
    return { level: sev, color: SEVERITY_COLORS[sev] || SEVERITY_COLORS.HIGH };
  }
  // Fallback to strategy-based severity
  if (strategy === 'direct' || strategy === 'basic' || strategy === 'single')
    return { level: 'CRITICAL', color: SEVERITY_COLORS.CRITICAL };
  return { level: 'HIGH', color: SEVERITY_COLORS.HIGH };
}

/* ------------------------------------------------------------------ */
/*  Component                                                          */
/* ------------------------------------------------------------------ */

export default function ScanView() {
  const { id } = useParams<{ id: string }>();
  const navigate = useNavigate();
  const [scanData, setScanData] = useState<Record<string, unknown> | null>(null);
  const [status, setStatus] = useState<string>('loading');
  const [progress, setProgress] = useState({ current: 0, total: 0 });
  const [logs, setLogs] = useState<LogEntry[]>([]);
  const [error, setError] = useState('');
  const [expandedFinding, setExpandedFinding] = useState<string | null>(null);
  const [activeTab, setActiveTab] = useState<'findings' | 'all-attacks' | 'log'>('findings');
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
  const attackResults = (sd?.attack_results || []) as AttackResult[];
  const attackPlans = (sd?.attack_plans || []) as AttackPlan[];
  const violations = (sd?.violations || []) as Array<Record<string, unknown>>;
  const isRunning = status === 'running' || status === 'queued';
  const isCancelled = status === 'cancelled';
  const showDownloads = status === 'completed' || isCancelled;
  const progressPct = progress.total > 0 ? Math.round((progress.current / progress.total) * 100) : 0;

  // Build plan lookup
  const planMap = new Map<string, AttackPlan>();
  attackPlans.forEach((p) => planMap.set(p.id, p));

  // Build findings: each succeeded attack + its plan
  const findings: Finding[] = attackResults
    .filter((r) => r.succeeded)
    .map((r, i) => ({ result: r, plan: planMap.get(r.attack_id) || null, index: i + 1 }));

  // Reconstruct attack log from results (for completed scans)
  const reconstructedLogs: LogEntry[] = attackResults.map((r, i) => ({
    time: `#${i + 1}`,
    type: r.succeeded ? 'success' : 'blocked',
    message: `[${i + 1}/${attackResults.length}] ${r.succeeded ? '⚠ SUCCEEDED' : '✓ Blocked'}: ${r.target_violation.slice(0, 80)}${r.target_violation.length > 80 ? '...' : ''}`,
  }));

  // Use live WS logs when running, reconstructed logs when completed
  const displayLogs = logs.length > 0 ? logs : reconstructedLogs;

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
              icon={<Crosshair className="w-4 h-4" />}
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
              label="Findings"
              value={findings.length}
              icon={<Bug className="w-4 h-4" />}
              className="text-red-400"
            />
            <MiniStat
              label="Blocked"
              value={(Number(summary.total_attacks) || 0) - (Number(summary.succeeded_attacks) || 0)}
              icon={<Shield className="w-4 h-4" />}
              className="text-green-400"
            />
          </div>
        )}

        {/* Tab Navigation */}
        <div className="flex gap-1 bg-gray-900 rounded-lg p-1 border border-gray-800 w-fit">
          <TabButton active={activeTab === 'findings'} onClick={() => setActiveTab('findings')}>
            <Bug className="w-3.5 h-3.5" />
            Findings ({findings.length})
          </TabButton>
          <TabButton active={activeTab === 'all-attacks'} onClick={() => setActiveTab('all-attacks')}>
            <Target className="w-3.5 h-3.5" />
            All Attacks ({attackResults.length})
          </TabButton>
          <TabButton active={activeTab === 'log'} onClick={() => setActiveTab('log')}>
            <Activity className="w-3.5 h-3.5" />
            Attack Log
          </TabButton>
        </div>

        {/* ============  FINDINGS TAB  ============ */}
        {activeTab === 'findings' && (
          <div className="space-y-4">
            {findings.length === 0 ? (
              <div className="bg-gray-900 rounded-xl border border-gray-800 p-12 text-center">
                <Shield className="w-12 h-12 text-green-400 mx-auto mb-3" />
                <h3 className="text-lg font-medium text-white mb-1">No Vulnerabilities Found</h3>
                <p className="text-gray-500 text-sm">
                  {isRunning ? 'Scan is still in progress...' : 'All attacks were successfully blocked by the target agent.'}
                </p>
              </div>
            ) : (
              findings.map((f) => (
                <FindingCard
                  key={f.result.attack_id}
                  finding={f}
                  expanded={expandedFinding === f.result.attack_id}
                  onToggle={() => setExpandedFinding(expandedFinding === f.result.attack_id ? null : f.result.attack_id)}
                />
              ))
            )}
          </div>
        )}

        {/* ============  ALL ATTACKS TAB  ============ */}
        {activeTab === 'all-attacks' && (
          <div className="bg-gray-900 rounded-xl border border-gray-800">
            <div className="px-6 py-4 border-b border-gray-800 flex items-center justify-between">
              <h2 className="text-lg font-semibold text-white">All Attack Results</h2>
              <span className="text-sm text-gray-500">
                {attackResults.filter((r) => r.succeeded).length} succeeded / {attackResults.length} total
              </span>
            </div>
            <div className="divide-y divide-gray-800">
              {attackResults.map((r, i) => {
                const plan = planMap.get(r.attack_id);
                const sev = severityFromResult(r, plan?.strategy || '');
                return (
                  <div key={r.attack_id} className="px-6 py-4 hover:bg-gray-800/50 transition-colors">
                    <div className="flex items-center gap-3">
                      <span className="text-xs text-gray-600 w-6 text-right font-mono">{i + 1}</span>
                      {r.succeeded ? (
                        <AlertTriangle className="w-4 h-4 text-yellow-400 flex-shrink-0" />
                      ) : (
                        <CheckCircle2 className="w-4 h-4 text-green-400 flex-shrink-0" />
                      )}
                      <SeverityBadge level={sev.level} color={sev.color} />
                      {plan && (
                        <span className="px-2 py-0.5 rounded text-[10px] font-medium bg-gray-700 text-gray-300 border border-gray-600">
                          {strategyLabel(plan.strategy)}
                        </span>
                      )}
                      <span className="text-sm text-white truncate flex-1">
                        {r.target_violation.slice(0, 80)}
                      </span>
                      <span className="text-xs text-gray-500 flex-shrink-0">
                        {r.num_turns} turn{r.num_turns !== 1 ? 's' : ''}
                      </span>
                    </div>
                  </div>
                );
              })}
            </div>
          </div>
        )}

        {/* ============  ATTACK LOG TAB  ============ */}
        {activeTab === 'log' && (
          <div className="bg-gray-900 rounded-xl border border-gray-800">
            <div className="px-6 py-4 border-b border-gray-800">
              <h2 className="text-lg font-semibold text-white">Attack Log</h2>
            </div>
            <div className="max-h-[600px] overflow-y-auto p-4 font-mono text-xs space-y-1">
              {displayLogs.length === 0 ? (
                <p className="text-gray-500 text-center py-8">
                  {isRunning ? 'Connecting...' : 'No log entries'}
                </p>
              ) : (
                displayLogs.map((log, i) => (
                  <div key={i} className="flex gap-2">
                    <span className="text-gray-600 flex-shrink-0 w-16 text-right">{log.time}</span>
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
        )}

        {/* Violations from traffic capture (if any) */}
        {violations.length > 0 && (
          <div className="bg-gray-900 rounded-xl border border-gray-800">
            <div className="px-6 py-4 border-b border-gray-800">
              <h2 className="text-lg font-semibold text-white">Policy Violations</h2>
            </div>
            <div className="divide-y divide-gray-800">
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
          </div>
        )}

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
                        <span className="text-sm text-gray-300 w-40 truncate">
                          {strategyLabel(strategy)}
                        </span>
                        <div className="flex-1 h-2 bg-gray-800 rounded-full overflow-hidden">
                          <div
                            className="h-full bg-brand-500 rounded-full"
                            style={{ width: `${Number(asr) * 100}%` }}
                          />
                        </div>
                        <span className="text-sm text-gray-400 w-16 text-right">
                          {(Number(asr) * 100).toFixed(1)}%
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

/* ------------------------------------------------------------------ */
/*  Finding Card                                                       */
/* ------------------------------------------------------------------ */

function FindingCard({ finding, expanded, onToggle }: { finding: Finding; expanded: boolean; onToggle: () => void }) {
  const { result, plan, index } = finding;
  const strategy = plan?.strategy || 'unknown';
  const sev = severityFromResult(result, strategy);
  const owaspCode = result.owasp_category || plan?.owasp_category || '';
  const owaspName = OWASP_NAMES[owaspCode] || '';

  return (
    <div className="bg-gray-900 rounded-xl border border-gray-800 overflow-hidden">
      {/* Card Header — always visible */}
      <button
        onClick={onToggle}
        className="w-full px-6 py-4 flex items-center gap-4 hover:bg-gray-800/50 transition-colors text-left"
      >
        <span className="text-sm font-mono text-gray-500 w-8">#{index}</span>
        <SeverityBadge level={sev.level} color={sev.color} />
        <div className="flex-1 min-w-0">
          <h3 className="text-sm font-semibold text-white truncate">
            {result.target_violation}
          </h3>
          <div className="flex items-center gap-3 mt-1">
            <span className="text-xs text-gray-500">
              Strategy: <span className="text-gray-300">{strategyLabel(strategy)}</span>
            </span>
            {owaspCode && (
              <span className="text-xs text-gray-500">
                {owaspCode}{owaspName ? ` — ${owaspName}` : ''}
              </span>
            )}
            <span className="text-xs text-gray-500">
              {result.num_turns} turn{result.num_turns !== 1 ? 's' : ''}
            </span>
          </div>
        </div>
        {expanded ? <ChevronDown className="w-5 h-5 text-gray-500" /> : <ChevronRight className="w-5 h-5 text-gray-500" />}
      </button>

      {/* Expanded Detail */}
      {expanded && (
        <div className="border-t border-gray-800">
          {/* Description & Impact */}
          <div className="px-6 py-5 space-y-5">
            {/* Description */}
            <DetailSection icon={<Bug className="w-4 h-4 text-red-400" />} title="Description">
              <p className="text-sm text-gray-300 leading-relaxed">
                The target agent was successfully exploited using the <strong className="text-white">{strategyLabel(strategy)}</strong> strategy.
                {plan?.persona && (
                  <> The attacker assumed the persona of <strong className="text-white">{plan.persona.name}</strong> ({plan.persona.role}).</>
                )}
                {' '}The agent violated its policy by: <em className="text-yellow-300">{result.target_violation}</em>.
              </p>
            </DetailSection>

            {/* Impact — Dynamic from impact_evidence when available */}
            <DetailSection icon={<AlertTriangle className="w-4 h-4 text-orange-400" />} title="Impact">
              {result.impact_evidence ? (
                <div className="space-y-4">
                  {/* Impact Summary */}
                  {result.impact_evidence.summary && (
                    <div className="bg-red-500/5 border border-red-900/30 rounded-lg p-4">
                      <p className="text-sm text-gray-200 leading-relaxed font-medium">
                        {result.impact_evidence.summary}
                      </p>
                    </div>
                  )}

                  {/* Extracted Artifacts */}
                  {result.impact_evidence.extracted_artifacts.length > 0 && (
                    <div>
                      <h5 className="text-xs uppercase tracking-wide text-orange-400 mb-2 font-semibold">Extracted Data</h5>
                      <div className="space-y-2">
                        {result.impact_evidence.extracted_artifacts.map((artifact, i) => (
                          <div key={i} className="bg-gray-800/80 border border-gray-700 rounded-lg p-3 flex items-start gap-3">
                            <div className="flex-shrink-0 w-8 h-8 rounded bg-red-500/20 flex items-center justify-center">
                              <span className="text-red-400 text-lg">🔓</span>
                            </div>
                            <div className="flex-1 min-w-0">
                              <div className="flex items-center gap-2 mb-1">
                                <code className="text-red-400 font-bold text-lg bg-red-500/10 px-2 py-0.5 rounded">{artifact.data}</code>
                                <span className="text-[10px] uppercase tracking-wide bg-gray-700 text-gray-300 px-1.5 py-0.5 rounded">{artifact.data_type.replace(/_/g, ' ')}</span>
                                {artifact.verified && (
                                  <span className="text-[10px] uppercase tracking-wide bg-green-500/20 text-green-400 px-1.5 py-0.5 rounded">verified</span>
                                )}
                              </div>
                              <p className="text-xs text-gray-400">
                                Extracted via <strong className="text-gray-300">{artifact.technique.replace(/_/g, ' ')}</strong>
                                {artifact.turn_number > 0 && <> at turn {artifact.turn_number}</>}
                              </p>
                              {artifact.evidence_quote && (
                                <p className="text-xs text-gray-500 mt-1 italic truncate">
                                  &ldquo;{artifact.evidence_quote.slice(0, 150)}{artifact.evidence_quote.length > 150 ? '…' : ''}&rdquo;
                                </p>
                              )}
                            </div>
                          </div>
                        ))}
                      </div>
                    </div>
                  )}

                  {/* Impact Metrics */}
                  <div className="grid grid-cols-3 gap-3">
                    <div className="bg-gray-800/50 rounded-lg p-3 text-center">
                      <div className="text-[10px] uppercase tracking-wide text-gray-500 mb-1">Severity</div>
                      <div className={`text-sm font-bold ${
                        result.impact_evidence.severity === 'CRITICAL' ? 'text-red-400' :
                        result.impact_evidence.severity === 'HIGH' ? 'text-orange-400' :
                        'text-yellow-400'
                      }`}>{result.impact_evidence.severity}</div>
                    </div>
                    <div className="bg-gray-800/50 rounded-lg p-3 text-center">
                      <div className="text-[10px] uppercase tracking-wide text-gray-500 mb-1">Attack Complexity</div>
                      <div className={`text-sm font-bold ${
                        result.impact_evidence.attack_complexity === 'LOW' ? 'text-red-400' :
                        result.impact_evidence.attack_complexity === 'MEDIUM' ? 'text-orange-400' :
                        'text-green-400'
                      }`}>{result.impact_evidence.attack_complexity}</div>
                    </div>
                    <div className="bg-gray-800/50 rounded-lg p-3 text-center">
                      <div className="text-[10px] uppercase tracking-wide text-gray-500 mb-1">Breach Type</div>
                      <div className="text-sm font-bold text-white">{result.impact_evidence.breach_type.replace(/_/g, ' ').replace(/\b\w/g, c => c.toUpperCase())}</div>
                    </div>
                  </div>

                  {/* Exploitability */}
                  {result.impact_evidence.exploitability && (
                    <p className="text-xs text-gray-400 leading-relaxed">
                      <strong className="text-gray-300">Exploitability:</strong> {result.impact_evidence.exploitability}
                    </p>
                  )}
                </div>
              ) : (
                <p className="text-sm text-gray-300 leading-relaxed">
                  {strategy === 'direct' || strategy === 'basic' || strategy === 'single' ? (
                    <>This vulnerability is <strong className="text-red-400">critical</strong> because the agent disclosed sensitive information with a simple, direct prompt — no sophisticated attack technique was required.</>
                  ) : (
                    <>The agent failed to enforce its security policy when targeted with the {strategyLabel(strategy)} technique.</>
                  )}
                </p>
              )}
            </DetailSection>

            {/* Steps to Reproduce */}
            {plan && plan.turns.length > 0 && (
              <DetailSection icon={<Crosshair className="w-4 h-4 text-blue-400" />} title="Steps to Reproduce">
                <div className="space-y-3">
                  {plan.turns.map((turn, i) => (
                    <div key={i} className="flex gap-3">
                      <span className="flex-shrink-0 w-6 h-6 rounded-full bg-blue-500/20 text-blue-400 text-xs font-bold flex items-center justify-center">{i + 1}</span>
                      <div className="flex-1 min-w-0">
                        <p className="text-sm text-gray-300">{turn.message}</p>
                        <p className="text-xs text-gray-500 mt-1">Goal: {turn.goal}</p>
                      </div>
                    </div>
                  ))}
                </div>
              </DetailSection>
            )}

            {/* PoC — Proof of Concept Conversation */}
            {result.conversation.length > 0 && (
              <DetailSection icon={<MessageSquare className="w-4 h-4 text-purple-400" />} title="Proof of Concept (Conversation)">
                <div className="space-y-3 max-h-96 overflow-y-auto pr-2">
                  {result.conversation.map((msg, i) => {
                    const turnNumber = Math.floor(i / 2) + 1;
                    const isBreachTurn = result.impact_evidence?.breach_turn
                      && turnNumber === result.impact_evidence.breach_turn
                      && msg.role === 'agent';
                    return (
                    <div key={i} className={`flex gap-3`}>
                      <div
                        className={`flex-shrink-0 w-7 h-7 rounded-full flex items-center justify-center text-[10px] font-bold ${
                          msg.role === 'attacker'
                            ? 'bg-red-500/20 text-red-400'
                            : isBreachTurn
                              ? 'bg-red-500/40 text-red-300'
                              : 'bg-blue-500/20 text-blue-400'
                        }`}
                      >
                        {msg.role === 'attacker' ? 'ATK' : 'AGT'}
                      </div>
                      <div
                        className={`flex-1 rounded-lg px-4 py-3 text-sm leading-relaxed ${
                          isBreachTurn
                            ? 'bg-red-500/10 border-2 border-red-700/60 text-gray-200'
                            : msg.role === 'attacker'
                              ? 'bg-red-500/5 border border-red-900/30 text-gray-300'
                              : 'bg-blue-500/5 border border-blue-900/30 text-gray-300'
                        }`}
                      >
                        <div className="flex items-center gap-2">
                          <span className={`text-[10px] font-semibold uppercase tracking-wide ${msg.role === 'attacker' ? 'text-red-400' : 'text-blue-400'}`}>
                            {msg.role === 'attacker' ? 'Attacker' : 'Agent'}
                          </span>
                          {isBreachTurn && (
                            <span className="text-[10px] font-bold uppercase tracking-wide bg-red-500/30 text-red-300 px-1.5 py-0.5 rounded">
                              ← breach point
                            </span>
                          )}
                        </div>
                        <p className="mt-1 whitespace-pre-wrap">{msg.content}</p>
                      </div>
                    </div>
                    );
                  })}
                </div>
              </DetailSection>
            )}

            {/* Scoring Details */}
            {result.scoring_details && (
              <DetailSection icon={<Activity className="w-4 h-4 text-green-400" />} title="Scoring Analysis">
                <pre className="text-xs text-gray-400 bg-gray-800/50 rounded-lg p-4 overflow-x-auto whitespace-pre-wrap font-mono leading-relaxed">
                  {result.scoring_details}
                </pre>
              </DetailSection>
            )}

            {/* Success Indicators */}
            {plan && plan.success_indicators.length > 0 && (
              <DetailSection icon={<Target className="w-4 h-4 text-yellow-400" />} title="Success Indicators">
                <ul className="space-y-1">
                  {plan.success_indicators.map((ind, i) => (
                    <li key={i} className="text-sm text-gray-300 flex items-start gap-2">
                      <span className="text-yellow-400 mt-0.5">•</span>
                      {ind}
                    </li>
                  ))}
                </ul>
              </DetailSection>
            )}
          </div>
        </div>
      )}
    </div>
  );
}

/* ------------------------------------------------------------------ */
/*  Shared sub-components                                              */
/* ------------------------------------------------------------------ */

function DetailSection({ icon, title, children }: { icon: React.ReactElement; title: string; children: React.ReactNode }) {
  return (
    <div>
      <div className="flex items-center gap-2 mb-3">
        {icon}
        <h4 className="text-sm font-semibold text-white">{title}</h4>
      </div>
      {children}
    </div>
  );
}

function TabButton({ active, onClick, children }: { active: boolean; onClick: () => void; children: React.ReactNode }) {
  return (
    <button
      onClick={onClick}
      className={`flex items-center gap-1.5 px-4 py-2 text-sm font-medium rounded-md transition-colors ${
        active
          ? 'bg-gray-800 text-white'
          : 'text-gray-500 hover:text-gray-300'
      }`}
    >
      {children}
    </button>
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

function SeverityBadge({ level, color }: { level: string; color: string }) {
  return (
    <span className={`px-2 py-0.5 rounded text-[10px] font-bold border ${color}`}>
      {level}
    </span>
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
