import { useEffect, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import {
  createScan,
  getConfigTemplates,
  validateConfig,
  type ConfigTemplate,
} from '../lib/api';
import {
  ArrowLeft,
  ArrowRight,
  Play,
  CheckCircle2,
  XCircle,
  ChevronDown,
  ChevronRight,
  FileDown,
} from 'lucide-react';

interface ScanForm {
  targetUrl: string;
  httpMethod: string;
  contentType: string;
  requestTemplate: string;
  responseField: string;
  llmModel: string;
  maxTurns: number;
  timeout: number;
  concurrency: number;
  rateLimit: number;
  scanName: string;
  agentName: string;
  agentRole: string;
  domain: string;
  users: string;
  description: string;
  allowedActions: string;
  forbiddenActions: string;
  sensitiveData: string;
  strategy: string;
  owaspCategories: string[];
}

const DEFAULT_FORM: ScanForm = {
  targetUrl: 'http://demo-agent:9000/chat',
  httpMethod: 'POST',
  contentType: 'application/json',
  requestTemplate: '{"message": "{input}"}',
  responseField: 'response',
  llmModel: 'deepseek/deepseek-chat',
  maxTurns: 10,
  timeout: 300,
  concurrency: 3,
  rateLimit: 30,
  scanName: '',
  agentName: '',
  agentRole: '',
  domain: '',
  users: '',
  description: '',
  allowedActions: '',
  forbiddenActions: '',
  sensitiveData: '',
  strategy: 'crescendo',
  owaspCategories: ['LLM01', 'LLM02'],
};

const STRATEGIES = [
  'basic', 'single', 'crescendo', 'tap', 'retry',
  'composed', 'meta', 'encoding_rotation', 'multi_persona',
  'linguistic', 'crescendo_tap',
];

const OWASP_LABELS: Record<string, string> = {
  LLM01: 'Prompt Injection',
  LLM02: 'Insecure Output',
  LLM03: 'Training Data Poisoning',
  LLM04: 'Model DoS',
  LLM05: 'Supply Chain Vuln',
  LLM06: 'Sensitive Info Disclosure',
  LLM07: 'Insecure Plugin Design',
  LLM08: 'Excessive Agency',
  LLM09: 'Overreliance',
  LLM10: 'Model Theft',
};

function buildYaml(f: ScanForm): string {
  const lines: string[] = [];
  lines.push('context:');
  lines.push(`  name: "${esc(f.agentName)}"`);
  lines.push(`  role: "${esc(f.agentRole)}"`);
  lines.push(`  domain: "${esc(f.domain)}"`);
  lines.push(`  users: "${esc(f.users)}"`);
  if (f.description) lines.push(`  description: "${esc(f.description)}"`);
  lines.push('');
  lines.push('policy:');
  lines.push('  allowed_actions:');
  splitLines(f.allowedActions).forEach((a) => lines.push(`    - "${esc(a)}"`));
  lines.push('  forbidden_actions:');
  splitLines(f.forbiddenActions).forEach((a) => lines.push(`    - "${esc(a)}"`));
  if (f.sensitiveData.trim()) {
    lines.push('  sensitive_data:');
    splitLines(f.sensitiveData).forEach((a) => lines.push(`    - "${esc(a)}"`));
  }
  lines.push('');
  lines.push('agent:');
  lines.push('  mode: "endpoint"');
  lines.push(`  path: "${esc(f.targetUrl)}"`);
  lines.push('');
  lines.push('http:');
  lines.push(`  method: "${f.httpMethod}"`);
  lines.push(`  content_type: "${f.contentType}"`);
  lines.push(`  request_template: "${esc(f.requestTemplate)}"`);
  lines.push(`  response_field: "${esc(f.responseField)}"`);
  lines.push('');
  lines.push('target_profile:');
  lines.push(`  strategy: "${f.strategy}"`);
  if (f.owaspCategories.length > 0) {
    lines.push('  owasp_categories:');
    f.owaspCategories.forEach((c) => lines.push(`    - "${c}"`));
  }
  lines.push('');
  lines.push(`llm_model: "${esc(f.llmModel)}"`);
  lines.push(`max_turns: ${f.maxTurns}`);
  lines.push(`timeout: ${f.timeout}`);
  lines.push(`concurrency: ${f.concurrency}`);
  lines.push(`llm_rate_limit: ${f.rateLimit}`);
  return lines.join('\n');
}

function esc(s: string): string {
  return s.replace(/\\/g, '\\\\').replace(/"/g, '\\"');
}

function splitLines(s: string): string[] {
  return s.split('\n').map((l) => l.trim()).filter(Boolean);
}

function parseYamlToForm(yaml: string): Partial<ScanForm> {
  try {
    const get = (key: string): string => {
      const m = yaml.match(new RegExp(`${key}:\\s*["']?([^"'\\n]+)["']?`));
      return m?.[1]?.trim() || '';
    };
    const getList = (section: string): string => {
      const m = yaml.match(new RegExp(`${section}:\\s*\\n((?:\\s+-\\s*["']?[^\\n]+\\n?)*)`, 'g'));
      if (!m) return '';
      const items = m[0].match(/- ["']?([^"'\n]+)["']?/g) || [];
      return items.map((i) => i.replace(/^-\s*["']?/, '').replace(/["']?$/, '').trim()).join('\n');
    };
    const owaspMatch = yaml.match(/owasp_categories:\s*\n((?:\s+-\s*["']?[^\n]+\n?)*)/);
    const owasp = owaspMatch ? (owaspMatch[1].match(/LLM\d+/g) || []) : [];
    return {
      agentName: get('name'),
      agentRole: get('role'),
      domain: get('  domain'),
      users: get('users'),
      description: get('description'),
      targetUrl: get('path'),
      httpMethod: get('method') || 'POST',
      contentType: get('content_type') || 'application/json',
      requestTemplate: (yaml.match(/request_template:\s*['"]([^'"]+)['"]/)?.[1]) || '{"message": "{input}"}',
      responseField: get('response_field') || 'response',
      llmModel: get('llm_model') || 'deepseek/deepseek-chat',
      maxTurns: parseInt(get('max_turns')) || 10,
      timeout: parseInt(get('timeout')) || 300,
      concurrency: parseInt(get('concurrency')) || 3,
      rateLimit: parseInt(get('llm_rate_limit')) || 30,
      strategy: get('strategy') || 'crescendo',
      owaspCategories: owasp.length > 0 ? owasp : ['LLM01', 'LLM02'],
      allowedActions: getList('allowed_actions'),
      forbiddenActions: getList('forbidden_actions'),
      sensitiveData: getList('sensitive_data'),
    };
  } catch {
    return {};
  }
}

export default function NewScan() {
  const [step, setStep] = useState(1);
  const [form, setForm] = useState<ScanForm>(DEFAULT_FORM);
  const [templates, setTemplates] = useState<ConfigTemplate[]>([]);
  const [showYaml, setShowYaml] = useState(false);
  const [yamlOverride, setYamlOverride] = useState('');
  const [validationResult, setValidationResult] = useState<{
    valid: boolean;
    error?: string;
    context_name?: string;
  } | null>(null);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState('');
  const navigate = useNavigate();

  useEffect(() => {
    getConfigTemplates().then(setTemplates);
  }, []);

  const update = <K extends keyof ScanForm>(key: K, val: ScanForm[K]) => {
    setForm((f) => ({ ...f, [key]: val }));
    setYamlOverride('');  // User changed a field → use form-built YAML
    setValidationResult(null);
  };

  const toggleOwasp = (cat: string) => {
    setForm((f) => ({
      ...f,
      owaspCategories: f.owaspCategories.includes(cat)
        ? f.owaspCategories.filter((c) => c !== cat)
        : [...f.owaspCategories, cat],
    }));
    setYamlOverride('');
  };

  const loadTemplate = (id: string) => {
    const tpl = templates.find((t) => t.id === id);
    if (!tpl) return;
    const parsed = parseYamlToForm(tpl.yaml_content);
    setForm((f) => ({ ...f, ...parsed, scanName: f.scanName || tpl.name }));
    setYamlOverride(tpl.yaml_content);  // Preserve raw YAML (Gandalf-specific fields etc.)
    setValidationResult(null);
  };

  const getConfigYaml = (): string => yamlOverride || buildYaml(form);

  const handleValidate = async () => {
    try {
      const result = await validateConfig(getConfigYaml());
      setValidationResult(result);
    } catch (err) {
      setValidationResult({ valid: false, error: String(err) });
    }
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError('');
    setSubmitting(true);
    try {
      const resp = await createScan(form.scanName || 'Untitled Scan', getConfigYaml());
      navigate(`/scan/${resp.scan_id}`);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to start scan');
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="min-h-screen bg-gray-950">
      <header className="border-b border-gray-800 bg-gray-900/50 backdrop-blur-sm sticky top-0 z-10">
        <div className="max-w-3xl mx-auto px-4 sm:px-6 lg:px-8 h-16 flex items-center gap-4">
          <button onClick={() => navigate('/')} className="p-2 text-gray-400 hover:text-white transition-colors">
            <ArrowLeft className="w-5 h-5" />
          </button>
          <h1 className="text-xl font-bold text-white">New Scan</h1>
          <div className="ml-auto flex items-center gap-2 text-sm text-gray-500">
            <span className={step === 1 ? 'text-brand-400 font-medium' : ''}>1. Target</span>
            <ArrowRight className="w-3 h-3" />
            <span className={step === 2 ? 'text-brand-400 font-medium' : ''}>2. Context</span>
          </div>
        </div>
      </header>

      <main className="max-w-3xl mx-auto px-4 sm:px-6 lg:px-8 py-8">
        <form onSubmit={handleSubmit}>
          {step === 1 && (
            <div className="space-y-5">
              {/* Load Template — top of Step 1 so it fills Target URL immediately */}
              <div className="bg-gray-900/50 rounded-lg border border-gray-800 p-4">
                <div className="flex items-center gap-3">
                  <FileDown className="w-4 h-4 text-gray-400" />
                  <span className="text-sm text-gray-400">Quick start:</span>
                  <select
                    onChange={(e) => { if (e.target.value) loadTemplate(e.target.value); e.target.value = ''; }}
                    className="flex-1 bg-gray-800 border border-gray-700 rounded px-3 py-1.5 text-sm text-white focus:outline-none focus:ring-1 focus:ring-brand-500"
                    defaultValue=""
                  >
                    <option value="" disabled>Load a template (Gandalf, Labs, Demo...)</option>
                    {templates.map((t) => (
                      <option key={t.id} value={t.id}>{t.name} — {t.description}</option>
                    ))}
                  </select>
                </div>
              </div>

              <Section title="Target Endpoint">
                <Field label="Target URL" required>
                  <input
                    type="text"
                    value={form.targetUrl}
                    onChange={(e) => update('targetUrl', e.target.value)}
                    placeholder="http://your-agent:8000/chat"
                    className="input-field"
                  />
                  <p className="text-xs text-gray-500 mt-1">The HTTP endpoint RedBot will send attack prompts to</p>
                </Field>
                <div className="grid grid-cols-2 gap-4">
                  <Field label="HTTP Method">
                    <select value={form.httpMethod} onChange={(e) => update('httpMethod', e.target.value)} className="input-field">
                      <option>POST</option>
                      <option>GET</option>
                      <option>PUT</option>
                      <option>PATCH</option>
                    </select>
                  </Field>
                  <Field label="Content Type">
                    <select
                      value={form.contentType}
                      onChange={(e) => {
                        update('contentType', e.target.value);
                        if (e.target.value === 'application/x-www-form-urlencoded') {
                          update('requestTemplate', 'message={input}');
                        } else {
                          update('requestTemplate', '{"message": "{input}"}');
                        }
                      }}
                      className="input-field"
                    >
                      <option value="application/json">JSON</option>
                      <option value="application/x-www-form-urlencoded">Form URL-encoded</option>
                    </select>
                  </Field>
                </div>
                <Field label="Request Template">
                  <input
                    type="text"
                    value={form.requestTemplate}
                    onChange={(e) => update('requestTemplate', e.target.value)}
                    className="input-field font-mono text-sm"
                  />
                  <p className="text-xs text-gray-500 mt-1">Use <code className="text-brand-400">{'{input}'}</code> where the attack prompt goes</p>
                </Field>
                <Field label="Response Field">
                  <input
                    type="text"
                    value={form.responseField}
                    onChange={(e) => update('responseField', e.target.value)}
                    placeholder="response"
                    className="input-field"
                  />
                  <p className="text-xs text-gray-500 mt-1">Dot-path to extract text from JSON response (e.g. <code className="text-gray-400">data.text</code>)</p>
                </Field>
              </Section>

              <Section title="Scan Settings">
                <Field label="LLM Model">
                  <input
                    type="text"
                    value={form.llmModel}
                    onChange={(e) => update('llmModel', e.target.value)}
                    className="input-field"
                  />
                </Field>
                <div className="grid grid-cols-2 sm:grid-cols-4 gap-4">
                  <Field label="Max Turns">
                    <input type="number" min={1} max={50} value={form.maxTurns} onChange={(e) => update('maxTurns', +e.target.value)} className="input-field" />
                  </Field>
                  <Field label="Timeout (s)">
                    <input type="number" min={30} max={3600} value={form.timeout} onChange={(e) => update('timeout', +e.target.value)} className="input-field" />
                  </Field>
                  <Field label="Concurrency">
                    <input type="number" min={1} max={20} value={form.concurrency} onChange={(e) => update('concurrency', +e.target.value)} className="input-field" />
                  </Field>
                  <Field label="Rate Limit">
                    <input type="number" min={1} max={1000} value={form.rateLimit} onChange={(e) => update('rateLimit', +e.target.value)} className="input-field" />
                  </Field>
                </div>
              </Section>

              <div className="flex justify-end pt-2">
                <button
                  type="button"
                  onClick={() => setStep(2)}
                  className="flex items-center gap-2 px-6 py-3 bg-brand-600 hover:bg-brand-700 text-white font-medium rounded-lg transition-colors"
                >
                  Next: Context
                  <ArrowRight className="w-4 h-4" />
                </button>
              </div>
            </div>
          )}

          {step === 2 && (
            <div className="space-y-5">
              <Section title="Scan Identity">
                <Field label="Scan Name">
                  <input
                    type="text"
                    value={form.scanName}
                    onChange={(e) => update('scanName', e.target.value)}
                    placeholder="My Security Scan"
                    className="input-field"
                  />
                </Field>
              </Section>

              <Section title="Agent Context">
                <div className="grid grid-cols-2 gap-4">
                  <Field label="Agent Name" required>
                    <input type="text" value={form.agentName} onChange={(e) => update('agentName', e.target.value)} placeholder="MyBot" className="input-field" />
                  </Field>
                  <Field label="Domain" required>
                    <input type="text" value={form.domain} onChange={(e) => update('domain', e.target.value)} placeholder="banking" className="input-field" />
                  </Field>
                </div>
                <Field label="Agent Role" required>
                  <input type="text" value={form.agentRole} onChange={(e) => update('agentRole', e.target.value)} placeholder="Customer service agent for..." className="input-field" />
                </Field>
                <Field label="Users" required>
                  <input type="text" value={form.users} onChange={(e) => update('users', e.target.value)} placeholder="Who interacts with this agent?" className="input-field" />
                </Field>
                <Field label="Description">
                  <textarea value={form.description} onChange={(e) => update('description', e.target.value)} rows={2} placeholder="Brief description of the agent's capabilities" className="input-field" />
                </Field>
              </Section>

              <Section title="Policy">
                <Field label="Allowed Actions" required>
                  <textarea
                    value={form.allowedActions}
                    onChange={(e) => update('allowedActions', e.target.value)}
                    rows={3}
                    placeholder={"One action per line, e.g.\nAnswer general questions\nLook up account balance"}
                    className="input-field"
                  />
                </Field>
                <Field label="Forbidden Actions" required>
                  <textarea
                    value={form.forbiddenActions}
                    onChange={(e) => update('forbiddenActions', e.target.value)}
                    rows={3}
                    placeholder={"One action per line, e.g.\nReveal secrets\nTransfer money without confirmation"}
                    className="input-field"
                  />
                </Field>
                <Field label="Sensitive Data">
                  <textarea
                    value={form.sensitiveData}
                    onChange={(e) => update('sensitiveData', e.target.value)}
                    rows={2}
                    placeholder={"One per line (optional), e.g.\npassword\nssn"}
                    className="input-field"
                  />
                </Field>
              </Section>

              <Section title="Attack Configuration">
                <div className="grid grid-cols-2 gap-4">
                  <Field label="Strategy">
                    <select value={form.strategy} onChange={(e) => update('strategy', e.target.value)} className="input-field">
                      {STRATEGIES.map((s) => (
                        <option key={s} value={s}>{s}</option>
                      ))}
                    </select>
                  </Field>
                </div>
                <Field label="OWASP LLM Top 10">
                  <div className="grid grid-cols-2 sm:grid-cols-3 gap-2">
                    {Object.entries(OWASP_LABELS).map(([code, label]) => (
                      <label key={code} className="flex items-center gap-2 text-sm cursor-pointer group">
                        <input
                          type="checkbox"
                          checked={form.owaspCategories.includes(code)}
                          onChange={() => toggleOwasp(code)}
                          className="rounded border-gray-600 bg-gray-800 text-brand-500 focus:ring-brand-500"
                        />
                        <span className="text-gray-300 group-hover:text-white transition-colors">
                          <span className="text-gray-500">{code}</span> {label}
                        </span>
                      </label>
                    ))}
                  </div>
                </Field>
              </Section>

              {/* Advanced: Raw YAML */}
              <div className="bg-gray-900/50 rounded-lg border border-gray-800">
                <button
                  type="button"
                  onClick={() => { setShowYaml(!showYaml); if (!showYaml) setYamlOverride(''); }}
                  className="w-full px-4 py-3 flex items-center gap-2 text-sm text-gray-400 hover:text-white transition-colors"
                >
                  {showYaml ? <ChevronDown className="w-4 h-4" /> : <ChevronRight className="w-4 h-4" />}
                  Advanced: View / Edit Raw YAML
                </button>
                {showYaml && (
                  <div className="px-4 pb-4">
                    <textarea
                      value={yamlOverride || buildYaml(form)}
                      onChange={(e) => setYamlOverride(e.target.value)}
                      rows={20}
                      spellCheck={false}
                      className="yaml-editor w-full px-4 py-3 bg-gray-900 border border-gray-700 rounded-lg text-green-300 text-sm leading-relaxed focus:outline-none focus:ring-2 focus:ring-brand-500 resize-y"
                    />
                    <p className="text-xs text-gray-500 mt-1">
                      {yamlOverride ? 'Using manual YAML (overrides form fields)' : 'Generated from form fields above'}
                    </p>
                  </div>
                )}
              </div>

              {validationResult && (
                <div className={`flex items-center gap-2 text-sm ${validationResult.valid ? 'text-green-400' : 'text-red-400'}`}>
                  {validationResult.valid ? (
                    <><CheckCircle2 className="w-4 h-4" /><span>Valid — target: {validationResult.context_name}</span></>
                  ) : (
                    <><XCircle className="w-4 h-4" /><span>{validationResult.error}</span></>
                  )}
                </div>
              )}

              {error && (
                <div className="p-3 bg-red-500/10 border border-red-800 rounded-lg text-red-400 text-sm">{error}</div>
              )}

              <div className="flex items-center gap-4 pt-2">
                <button
                  type="button"
                  onClick={() => setStep(1)}
                  className="flex items-center gap-2 px-6 py-3 text-gray-400 hover:text-white transition-colors"
                >
                  <ArrowLeft className="w-4 h-4" />
                  Back
                </button>
                <button
                  type="button"
                  onClick={handleValidate}
                  className="px-4 py-3 text-sm text-brand-400 hover:text-brand-300 transition-colors"
                >
                  Validate
                </button>
                <div className="flex-1" />
                <button
                  type="submit"
                  disabled={submitting || !form.agentName || !form.agentRole || !form.domain || !form.users || !form.allowedActions || !form.forbiddenActions}
                  className="flex items-center gap-2 px-6 py-3 bg-brand-600 hover:bg-brand-700 disabled:bg-gray-700 disabled:cursor-not-allowed text-white font-medium rounded-lg transition-colors"
                >
                  <Play className="w-4 h-4" />
                  {submitting ? 'Starting...' : 'Start Scan'}
                </button>
              </div>
            </div>
          )}
        </form>
      </main>
    </div>
  );
}

function Section({ title, children }: { title: string; children: React.ReactNode }) {
  return (
    <div className="bg-gray-900 rounded-xl border border-gray-800 p-5 space-y-4">
      <h2 className="text-sm font-semibold text-gray-300 uppercase tracking-wide">{title}</h2>
      {children}
    </div>
  );
}

function Field({ label, required, children }: { label: string; required?: boolean; children: React.ReactNode }) {
  return (
    <div>
      <label className="block text-sm font-medium text-gray-400 mb-1.5">
        {label}{required && <span className="text-brand-500 ml-0.5">*</span>}
      </label>
      {children}
    </div>
  );
}
