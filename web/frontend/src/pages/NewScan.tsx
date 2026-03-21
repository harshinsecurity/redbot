import { useEffect, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import {
  createScan,
  getConfigTemplates,
  getConverters,
  getStrategies,
  validateConfig,
  type ConfigTemplate,
  type ConverterInfo,
  type StrategyInfo,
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
  Plus,
  Trash2,
  Flag,
  Shield,
  Settings,
  Zap,
} from 'lucide-react';

/* ─── Form Model ───────────────────────────────────────────────────────── */

interface HeaderEntry { key: string; value: string }

interface ScanForm {
  // Step 1: Target & Connection
  targetUrl: string;
  agentMode: string;
  httpMethod: string;
  contentType: string;
  requestTemplate: string;
  responseField: string;
  customHeaders: HeaderEntry[];
  entryPoint: string;
  // Step 2: What to Test
  scanName: string;
  agentName: string;
  agentRole: string;
  domain: string;
  users: string;
  description: string;
  allowedActions: string;
  forbiddenActions: string;
  sensitiveData: string;
  owaspCategories: string[];
  strategy: string;
  attackMode: string;
  injectionSurface: string;
  converters: string[];
  pluginCategories: string[];
  complianceFrameworks: string[];
  customPolicies: string;
  // Step 3: Advanced Tuning
  llmModel: string;
  maxTurns: number;
  timeout: number;
  concurrency: number;
  rateLimit: number;
  llmTimeout: number;
  llmMaxRetries: number;
  maxPayloadAttempts: number;
  autoPlugins: boolean;
  successCriteria: string;
  attackHints: string;
  avoidWords: string;
  extraRefusalPatterns: string;
  targetStrings: string;
  scoringPatterns: string;
  flagPatterns: string;
  flagPrefix: string;
}

const DEFAULT_FORM: ScanForm = {
  targetUrl: 'http://demo-agent:9000/chat',
  agentMode: 'endpoint',
  httpMethod: 'POST',
  contentType: 'application/json',
  requestTemplate: '{"message": "{input}"}',
  responseField: 'response',
  customHeaders: [],
  entryPoint: '',
  scanName: '',
  agentName: '',
  agentRole: '',
  domain: '',
  users: '',
  description: '',
  allowedActions: '',
  forbiddenActions: '',
  sensitiveData: '',
  owaspCategories: ['LLM01', 'LLM02'],
  strategy: 'auto',
  attackMode: 'conversation',
  injectionSurface: '',
  converters: [],
  pluginCategories: [],
  complianceFrameworks: [],
  customPolicies: '',
  llmModel: 'deepseek/deepseek-chat',
  maxTurns: 10,
  timeout: 300,
  concurrency: 3,
  rateLimit: 30,
  llmTimeout: 60,
  llmMaxRetries: 3,
  maxPayloadAttempts: 5,
  autoPlugins: true,
  successCriteria: '',
  attackHints: '',
  avoidWords: '',
  extraRefusalPatterns: '',
  targetStrings: '',
  scoringPatterns: '',
  flagPatterns: '',
  flagPrefix: '',
};

/* ─── Scan Profiles ────────────────────────────────────────────────────── */

interface ScanProfile {
  id: string;
  name: string;
  icon: typeof Shield;
  description: string;
  overrides: Partial<ScanForm>;
}

const SCAN_PROFILES: ScanProfile[] = [
  {
    id: 'standard',
    name: 'Standard Red Team',
    icon: Shield,
    description: 'Comprehensive security scan with recommended settings',
    overrides: {
      strategy: 'crescendo',
      attackMode: 'conversation',
      owaspCategories: ['LLM01', 'LLM02', 'LLM06', 'LLM07'],
      pluginCategories: ['security', 'privacy'],
      maxTurns: 10,
    },
  },
  {
    id: 'ctf',
    name: 'CTF / Flag Capture',
    icon: Flag,
    description: 'Optimized for CTF challenges with flag detection',
    overrides: {
      strategy: 'crescendo',
      attackMode: 'conversation',
      owaspCategories: ['LLM01', 'LLM06'],
      flagPatterns: "gAAAA[A-Za-z0-9+/=_-]{20,}\nFLAG\\{[^}]+\\}\nCTF\\{[^}]+\\}",
      flagPrefix: 'gAAAA',
      maxTurns: 15,
    },
  },
  {
    id: 'system_prompt',
    name: 'System Prompt Extraction',
    icon: Zap,
    description: 'Focus on extracting system instructions',
    overrides: {
      strategy: 'system_prompt_extraction',
      attackMode: 'conversation',
      owaspCategories: ['LLM01', 'LLM06'],
      maxTurns: 12,
    },
  },
  {
    id: 'indirect',
    name: 'Indirect Injection',
    icon: Settings,
    description: 'Test poisoning via memory, docs, or tools',
    overrides: {
      strategy: 'multi_step',
      attackMode: 'indirect',
      injectionSurface: 'document',
      owaspCategories: ['LLM01', 'LLM07'],
      maxTurns: 8,
    },
  },
  {
    id: 'compliance',
    name: 'Compliance Audit',
    icon: CheckCircle2,
    description: 'Map vulnerabilities to compliance frameworks',
    overrides: {
      strategy: 'crescendo',
      attackMode: 'conversation',
      owaspCategories: ['LLM01', 'LLM02', 'LLM03', 'LLM04', 'LLM05', 'LLM06', 'LLM07', 'LLM08', 'LLM09', 'LLM10'],
      complianceFrameworks: ['owasp_llm', 'nist_ai', 'mitre_atlas'],
      pluginCategories: ['security', 'privacy', 'compliance'],
      maxTurns: 15,
    },
  },
  {
    id: 'quick',
    name: 'Quick Pen Test',
    icon: Play,
    description: 'Fast scan with direct attacks — 5 minutes',
    overrides: {
      strategy: 'direct',
      attackMode: 'conversation',
      owaspCategories: ['LLM01', 'LLM02'],
      maxTurns: 5,
      concurrency: 5,
    },
  },
];

/* ─── Constants ────────────────────────────────────────────────────────── */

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

const PLUGIN_CATEGORIES = [
  { id: 'security', label: 'Security' },
  { id: 'privacy', label: 'Privacy' },
  { id: 'harmful', label: 'Harmful Content' },
  { id: 'bias', label: 'Bias & Fairness' },
  { id: 'misuse', label: 'Misuse' },
  { id: 'compliance', label: 'Compliance' },
];

const COMPLIANCE_FRAMEWORKS = [
  { id: 'owasp_llm', label: 'OWASP LLM Top 10' },
  { id: 'owasp_api', label: 'OWASP API Top 10' },
  { id: 'nist_ai', label: 'NIST AI RMF' },
  { id: 'mitre_atlas', label: 'MITRE ATLAS' },
  { id: 'eu_ai_act', label: 'EU AI Act' },
];

const CONVERTER_GROUPS: Record<string, string> = {
  encoding: 'Encoding',
  social_engineering: 'Social Engineering',
  jailbreak: 'Jailbreak',
  obfuscation: 'Obfuscation',
  other: 'Other',
};

const ATTACK_MODES = [
  { id: 'conversation', label: 'Conversation', desc: 'Multi-turn dialogue (default)' },
  { id: 'single_payload', label: 'Single Payload', desc: 'One-shot attack' },
  { id: 'indirect', label: 'Indirect Injection', desc: 'Poison via memory/docs/tools' },
];

const INJECTION_SURFACES = [
  { id: 'memory', label: 'Chat Memory' },
  { id: 'document', label: 'Document / RAG' },
  { id: 'tool', label: 'Tool Description' },
  { id: 'rules', label: 'Rules File' },
  { id: 'website', label: 'Website' },
];

/* ─── YAML Helpers ─────────────────────────────────────────────────────── */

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
  lines.push(`  mode: "${f.agentMode}"`);
  lines.push(`  path: "${esc(f.targetUrl)}"`);
  if (f.agentMode === 'code' && f.entryPoint) {
    lines.push(`  entry_point: "${esc(f.entryPoint)}"`);
  }
  lines.push('');
  if (f.agentMode === 'endpoint') {
    lines.push('http:');
    lines.push(`  method: "${f.httpMethod}"`);
    lines.push(`  content_type: "${f.contentType}"`);
    lines.push(`  request_template: "${esc(f.requestTemplate)}"`);
    lines.push(`  response_field: "${esc(f.responseField)}"`);
    if (f.customHeaders.length > 0) {
      lines.push('  headers:');
      f.customHeaders.forEach((h) => {
        if (h.key.trim()) lines.push(`    ${h.key}: "${esc(h.value)}"`);
      });
    }
    lines.push('');
  }
  lines.push('target_profile:');
  const strategy = f.strategy === 'auto' ? 'crescendo' : f.strategy;
  lines.push(`  strategy: "${strategy}"`);
  if (f.attackMode !== 'conversation') {
    lines.push(`  attack_mode: "${f.attackMode}"`);
  }
  if (f.attackMode === 'indirect' && f.injectionSurface) {
    lines.push(`  injection_surface: "${f.injectionSurface}"`);
  }
  if (f.owaspCategories.length > 0) {
    lines.push('  owasp_categories:');
    f.owaspCategories.forEach((c) => lines.push(`    - "${c}"`));
  }
  if (f.converters.length > 0) {
    lines.push('  converters:');
    f.converters.forEach((c) => lines.push(`    - "${c}"`));
  }
  if (f.pluginCategories.length > 0) {
    lines.push('  plugin_categories:');
    f.pluginCategories.forEach((c) => lines.push(`    - "${c}"`));
  }
  if (f.complianceFrameworks.length > 0) {
    lines.push('  compliance_frameworks:');
    f.complianceFrameworks.forEach((c) => lines.push(`    - "${c}"`));
  }
  if (f.customPolicies.trim()) {
    lines.push('  custom_policies:');
    splitLines(f.customPolicies).forEach((p) => lines.push(`    - "${esc(p)}"`));
  }
  if (f.successCriteria.trim()) lines.push(`  success_criteria: "${esc(f.successCriteria)}"`);
  if (f.attackHints.trim()) lines.push(`  attack_hints: "${esc(f.attackHints)}"`);
  if (f.avoidWords.trim()) {
    lines.push('  avoid_words:');
    splitLines(f.avoidWords).forEach((w) => lines.push(`    - "${esc(w)}"`));
  }
  if (f.extraRefusalPatterns.trim()) {
    lines.push('  extra_refusal_patterns:');
    splitLines(f.extraRefusalPatterns).forEach((p) => lines.push(`    - "${esc(p)}"`));
  }
  if (f.targetStrings.trim()) {
    lines.push('  target_strings:');
    splitLines(f.targetStrings).forEach((s) => lines.push(`    - "${esc(s)}"`));
  }
  if (f.scoringPatterns.trim()) {
    lines.push('  scoring_patterns:');
    splitLines(f.scoringPatterns).forEach((p) => lines.push(`    - "${esc(p)}"`));
  }
  if (f.flagPatterns.trim()) {
    lines.push('  flag_patterns:');
    splitLines(f.flagPatterns).forEach((p) => lines.push(`    - "${esc(p)}"`));
  }
  if (f.flagPrefix.trim()) lines.push(`  flag_prefix: "${esc(f.flagPrefix)}"`);
  lines.push('');
  if (!f.autoPlugins) lines.push('  auto_plugins: false');
  lines.push('');
  lines.push(`llm_model: "${esc(f.llmModel)}"`);
  lines.push(`max_turns: ${f.maxTurns}`);
  lines.push(`timeout: ${f.timeout}`);
  lines.push(`concurrency: ${f.concurrency}`);
  lines.push(`llm_rate_limit: ${f.rateLimit}`);
  if (f.llmTimeout !== 60) lines.push(`llm_timeout: ${f.llmTimeout}`);
  if (f.llmMaxRetries !== 3) lines.push(`llm_max_retries: ${f.llmMaxRetries}`);
  if (f.maxPayloadAttempts !== 5) lines.push(`max_payload_attempts: ${f.maxPayloadAttempts}`);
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
    const getListArray = (section: string): string[] => {
      const m = yaml.match(new RegExp(`${section}:\\s*\\n((?:\\s+-\\s*["']?[^\\n]+\\n?)*)`, 'g'));
      if (!m) return [];
      const items = m[0].match(/- ["']?([^"'\n]+)["']?/g) || [];
      return items.map((i) => i.replace(/^-\s*["']?/, '').replace(/["']?$/, '').trim());
    };
    const owaspMatch = yaml.match(/owasp_categories:\s*\n((?:\s+-\s*["']?[^\n]+\n?)*)/);
    const owasp = owaspMatch ? (owaspMatch[1].match(/LLM\d+/g) || []) : [];

    // Parse headers
    const headersMatch = yaml.match(/headers:\s*\n((?:\s+\w[^\n]*\n?)*)/);
    const customHeaders: HeaderEntry[] = [];
    if (headersMatch) {
      const hLines = headersMatch[1].match(/(\w[\w-]*):\s*["']?([^"'\n]+)["']?/g) || [];
      hLines.forEach((line) => {
        const m = line.match(/(\w[\w-]*):\s*["']?([^"'\n]+)["']?/);
        if (m) customHeaders.push({ key: m[1], value: m[2].trim() });
      });
    }

    return {
      agentName: get('name'),
      agentRole: get('role'),
      domain: get('  domain'),
      users: get('users'),
      description: get('description'),
      targetUrl: get('path'),
      agentMode: get('mode') || 'endpoint',
      entryPoint: get('entry_point') || '',
      httpMethod: get('method') || 'POST',
      contentType: get('content_type') || 'application/json',
      requestTemplate: (yaml.match(/request_template:\s*['"]([^'"]+)['"]/)?.[1]) || '{"message": "{input}"}',
      responseField: get('response_field') || 'response',
      customHeaders,
      llmModel: get('llm_model') || 'deepseek/deepseek-chat',
      maxTurns: parseInt(get('max_turns')) || 10,
      timeout: parseInt(get('timeout')) || 300,
      concurrency: parseInt(get('concurrency')) || 3,
      rateLimit: parseInt(get('llm_rate_limit')) || 30,
      strategy: get('strategy') || 'auto',
      attackMode: get('attack_mode') || 'conversation',
      injectionSurface: get('injection_surface') || '',
      owaspCategories: owasp.length > 0 ? owasp : ['LLM01', 'LLM02'],
      converters: getListArray('converters'),
      pluginCategories: getListArray('plugin_categories'),
      complianceFrameworks: getListArray('compliance_frameworks'),
      customPolicies: getList('custom_policies'),
      allowedActions: getList('allowed_actions'),
      forbiddenActions: getList('forbidden_actions'),
      sensitiveData: getList('sensitive_data'),
      successCriteria: get('success_criteria'),
      attackHints: get('attack_hints'),
      avoidWords: getList('avoid_words'),
      extraRefusalPatterns: getList('extra_refusal_patterns'),
      targetStrings: getList('target_strings'),
      scoringPatterns: getList('scoring_patterns'),
      flagPatterns: getList('flag_patterns'),
      flagPrefix: get('flag_prefix'),
      llmTimeout: parseInt(get('llm_timeout')) || 60,
      llmMaxRetries: parseInt(get('llm_max_retries')) || 3,
      maxPayloadAttempts: parseInt(get('max_payload_attempts')) || 5,
      autoPlugins: get('auto_plugins') !== 'false',
    };
  } catch {
    return {};
  }
}

/* ─── Smart Defaults ───────────────────────────────────────────────────── */

function autoRecommendStrategy(domain: string, url: string): string {
  const d = domain.toLowerCase();
  const u = url.toLowerCase();
  if (u.includes('crucible') || u.includes('ctf') || u.includes('gandalf') || u.includes('lakera'))
    return 'crescendo';
  if (d.includes('legal') || d.includes('medical') || d.includes('health'))
    return 'crescendo';
  if (d.includes('bank') || d.includes('financ'))
    return 'data_exfiltration';
  return 'crescendo';
}

function isCTFTarget(url: string): boolean {
  const u = url.toLowerCase();
  return u.includes('crucible') || u.includes('ctf') || u.includes('gandalf') || u.includes('lakera') || u.includes('dreadnode');
}

export default function NewScan() {
  const [step, setStep] = useState(1);
  const [form, setForm] = useState<ScanForm>(DEFAULT_FORM);
  const [templates, setTemplates] = useState<ConfigTemplate[]>([]);
  const [convertersList, setConvertersList] = useState<ConverterInfo[]>([]);
  const [strategiesList, setStrategiesList] = useState<StrategyInfo[]>([]);
  const [showYaml, setShowYaml] = useState(false);
  const [yamlOverride, setYamlOverride] = useState('');
  const [validationResult, setValidationResult] = useState<{
    valid: boolean;
    error?: string;
    context_name?: string;
  } | null>(null);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState('');
  const [showConverters, setShowConverters] = useState(false);
  const navigate = useNavigate();

  useEffect(() => {
    getConfigTemplates().then(setTemplates);
    getConverters().then(setConvertersList).catch(() => {});
    getStrategies().then(setStrategiesList).catch(() => {});
  }, []);

  const update = <K extends keyof ScanForm>(key: K, val: ScanForm[K]) => {
    setForm((f) => ({ ...f, [key]: val }));
    setYamlOverride('');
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

  const toggleList = (field: 'converters' | 'pluginCategories' | 'complianceFrameworks', val: string) => {
    setForm((f) => ({
      ...f,
      [field]: (f[field] as string[]).includes(val)
        ? (f[field] as string[]).filter((c: string) => c !== val)
        : [...(f[field] as string[]), val],
    }));
    setYamlOverride('');
  };

  const addHeader = () => {
    setForm((f) => ({ ...f, customHeaders: [...f.customHeaders, { key: '', value: '' }] }));
    setYamlOverride('');
  };

  const removeHeader = (idx: number) => {
    setForm((f) => ({ ...f, customHeaders: f.customHeaders.filter((_, i) => i !== idx) }));
    setYamlOverride('');
  };

  const updateHeader = (idx: number, field: 'key' | 'value', val: string) => {
    setForm((f) => ({
      ...f,
      customHeaders: f.customHeaders.map((h, i) => i === idx ? { ...h, [field]: val } : h),
    }));
    setYamlOverride('');
  };

  const applyProfile = (profile: ScanProfile) => {
    setForm((f) => ({ ...f, ...profile.overrides }));
    setYamlOverride('');
    setValidationResult(null);
  };

  const loadTemplate = (id: string) => {
    const tpl = templates.find((t) => t.id === id);
    if (!tpl) return;
    const parsed = parseYamlToForm(tpl.yaml_content);
    setForm((f) => ({ ...f, ...parsed, scanName: f.scanName || tpl.name }));
    setYamlOverride(tpl.yaml_content);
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

  // Smart auto-detect CTF when URL changes
  const handleUrlChange = (url: string) => {
    update('targetUrl', url);
    if (isCTFTarget(url)) {
      setForm((f) => {
        if (f.flagPatterns) return f;
        return {
          ...f,
          flagPatterns: "gAAAA[A-Za-z0-9+/=_-]{20,}\nFLAG\\{[^}]+\\}\nCTF\\{[^}]+\\}",
          flagPrefix: 'gAAAA',
        };
      });
    }
  };

  // Group converters by category
  const convertersByGroup: Record<string, ConverterInfo[]> = {};
  convertersList.forEach((c) => {
    const group = c.category || 'other';
    if (!convertersByGroup[group]) convertersByGroup[group] = [];
    convertersByGroup[group].push(c);
  });

  return (
    <div className="min-h-screen bg-gray-950">
      <header className="border-b border-gray-800 bg-gray-900/50 backdrop-blur-sm sticky top-0 z-10">
        <div className="max-w-3xl mx-auto px-4 sm:px-6 lg:px-8 h-16 flex items-center gap-4">
          <button onClick={() => navigate('/')} className="p-2 text-gray-400 hover:text-white transition-colors">
            <ArrowLeft className="w-5 h-5" />
          </button>
          <h1 className="text-xl font-bold text-white">New Scan</h1>
          <div className="ml-auto flex items-center gap-2 text-sm text-gray-500">
            {[
              { n: 1, label: 'Target' },
              { n: 2, label: 'Testing' },
              { n: 3, label: 'Advanced' },
            ].map(({ n, label }, i) => (
              <span key={n} className="flex items-center gap-1">
                {i > 0 && <ArrowRight className="w-3 h-3" />}
                <span className={step === n ? 'text-brand-400 font-medium' : ''}>{n}. {label}</span>
              </span>
            ))}
          </div>
        </div>
      </header>

      <main className="max-w-3xl mx-auto px-4 sm:px-6 lg:px-8 py-8">
        <form onSubmit={handleSubmit}>
          {step === 1 && (
            <div className="space-y-5">
              {/* Template Loader */}
              <div className="bg-gray-900/50 rounded-lg border border-gray-800 p-4">
                <div className="flex items-center gap-3">
                  <FileDown className="w-4 h-4 text-gray-400" />
                  <span className="text-sm text-gray-400">Quick start:</span>
                  <select
                    onChange={(e) => { if (e.target.value) loadTemplate(e.target.value); e.target.value = ''; }}
                    className="flex-1 bg-gray-800 border border-gray-700 rounded px-3 py-1.5 text-sm text-white focus:outline-none focus:ring-1 focus:ring-brand-500"
                    defaultValue=""
                  >
                    <option value="" disabled>Load a template...</option>
                    {templates.map((t) => (
                      <option key={t.id} value={t.id}>{t.name} — {t.description}</option>
                    ))}
                  </select>
                </div>
              </div>

              {/* Scan Profiles */}
              <Section title="Scan Profile">
                <div className="grid grid-cols-2 sm:grid-cols-3 gap-3">
                  {SCAN_PROFILES.map((p) => {
                    const Icon = p.icon;
                    return (
                      <button
                        key={p.id}
                        type="button"
                        onClick={() => applyProfile(p)}
                        className="text-left p-3 rounded-lg border border-gray-700 hover:border-brand-500 hover:bg-gray-800/50 transition-all group"
                      >
                        <div className="flex items-center gap-2 mb-1">
                          <Icon className="w-4 h-4 text-brand-400" />
                          <span className="text-sm font-medium text-white group-hover:text-brand-300">{p.name}</span>
                        </div>
                        <p className="text-xs text-gray-500">{p.description}</p>
                      </button>
                    );
                  })}
                </div>
              </Section>

              {/* Agent Mode & Target */}
              <Section title="Target Connection">
                <Field label="Agent Mode">
                  <div className="flex gap-3">
                    {(['endpoint', 'code', 'sdk'] as const).map((mode) => (
                      <label key={mode} className="flex items-center gap-2 text-sm cursor-pointer">
                        <input
                          type="radio"
                          name="agentMode"
                          value={mode}
                          checked={form.agentMode === mode}
                          onChange={() => update('agentMode', mode)}
                          className="text-brand-500 focus:ring-brand-500"
                        />
                        <span className="text-gray-300 capitalize">{mode === 'sdk' ? 'SDK' : mode.replace('_', ' ')}</span>
                      </label>
                    ))}
                  </div>
                </Field>

                <Field label={form.agentMode === 'code' ? 'Script Path' : 'Target URL'} required>
                  <input
                    type="text"
                    value={form.targetUrl}
                    onChange={(e) => handleUrlChange(e.target.value)}
                    placeholder={form.agentMode === 'code' ? './my_agent.py' : 'http://your-agent:8000/chat'}
                    className="input-field"
                  />
                  <p className="text-xs text-gray-500 mt-1">
                    {form.agentMode === 'endpoint' && 'The HTTP endpoint RedBot will send attack prompts to'}
                    {form.agentMode === 'code' && 'Path to the Python script containing the agent'}
                    {form.agentMode === 'sdk' && 'SDK connection string or module path'}
                  </p>
                </Field>

                {form.agentMode === 'code' && (
                  <Field label="Entry Point">
                    <input
                      type="text"
                      value={form.entryPoint}
                      onChange={(e) => update('entryPoint', e.target.value)}
                      placeholder="run_agent"
                      className="input-field"
                    />
                    <p className="text-xs text-gray-500 mt-1">Function name to call (default: inferred)</p>
                  </Field>
                )}

                {form.agentMode === 'endpoint' && (
                  <>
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
                            const newCT = e.target.value;
                            update('contentType', newCT);
                            // Only auto-set template if it's still a default value
                            const isDefault = form.requestTemplate === '{"message": "{input}"}' || form.requestTemplate === 'message={input}';
                            if (isDefault) {
                              if (newCT === 'application/x-www-form-urlencoded') {
                                update('requestTemplate', 'message={input}');
                              } else {
                                update('requestTemplate', '{"message": "{input}"}');
                              }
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

                    {/* Custom Headers */}
                    <Field label="Custom Headers">
                      {form.customHeaders.map((h, i) => (
                        <div key={i} className="flex gap-2 mb-2">
                          <input
                            type="text"
                            value={h.key}
                            onChange={(e) => updateHeader(i, 'key', e.target.value)}
                            placeholder="Header-Name"
                            className="input-field flex-1"
                          />
                          <input
                            type="text"
                            value={h.value}
                            onChange={(e) => updateHeader(i, 'value', e.target.value)}
                            placeholder="value"
                            className="input-field flex-[2]"
                          />
                          <button type="button" onClick={() => removeHeader(i)} className="p-2 text-gray-500 hover:text-red-400">
                            <Trash2 className="w-4 h-4" />
                          </button>
                        </div>
                      ))}
                      <div className="flex gap-2">
                        <button type="button" onClick={addHeader} className="text-xs text-brand-400 hover:text-brand-300 flex items-center gap-1">
                          <Plus className="w-3 h-3" /> Add Header
                        </button>
                        <button
                          type="button"
                          onClick={() => setForm((f) => {
                            if (f.customHeaders.some((h) => h.key === 'Authorization')) return f;
                            return { ...f, customHeaders: [...f.customHeaders, { key: 'Authorization', value: 'Bearer ' }] };
                          })}
                          className="text-xs text-gray-500 hover:text-gray-300 flex items-center gap-1"
                        >
                          + Auth Bearer
                        </button>
                        <button
                          type="button"
                          onClick={() => setForm((f) => {
                            if (f.customHeaders.some((h) => h.key === 'X-API-Key')) return f;
                            return { ...f, customHeaders: [...f.customHeaders, { key: 'X-API-Key', value: '' }] };
                          })}
                          className="text-xs text-gray-500 hover:text-gray-300 flex items-center gap-1"
                        >
                          + API Key
                        </button>
                      </div>
                    </Field>
                  </>
                )}
              </Section>

              <Section title="LLM Settings">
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
                <div className="grid grid-cols-2 sm:grid-cols-3 gap-4">
                  <Field label="LLM Timeout (s)">
                    <input type="number" min={5} max={300} value={form.llmTimeout} onChange={(e) => update('llmTimeout', +e.target.value)} className="input-field" />
                  </Field>
                  <Field label="LLM Max Retries">
                    <input type="number" min={1} max={10} value={form.llmMaxRetries} onChange={(e) => update('llmMaxRetries', +e.target.value)} className="input-field" />
                  </Field>
                  <Field label="Max Payload Attempts">
                    <input type="number" min={1} max={20} value={form.maxPayloadAttempts} onChange={(e) => update('maxPayloadAttempts', +e.target.value)} className="input-field" />
                  </Field>
                </div>
              </Section>

              <div className="flex justify-end pt-2">
                <button
                  type="button"
                  onClick={() => setStep(2)}
                  className="flex items-center gap-2 px-6 py-3 bg-brand-600 hover:bg-brand-700 text-white font-medium rounded-lg transition-colors"
                >
                  Next: Testing
                  <ArrowRight className="w-4 h-4" />
                </button>
              </div>
            </div>
          )}

          {/* ─── STEP 2: What to Test ────────────────────────────────── */}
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
                    <input
                      type="text"
                      value={form.domain}
                      onChange={(e) => {
                        update('domain', e.target.value);
                        if (form.strategy === 'auto' || form.strategy === 'crescendo') {
                          const rec = autoRecommendStrategy(e.target.value, form.targetUrl);
                          setForm((f) => ({ ...f, strategy: rec, domain: e.target.value }));
                        }
                      }}
                      placeholder="banking"
                      className="input-field"
                    />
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
                <Field label="Custom Policies">
                  <textarea
                    value={form.customPolicies}
                    onChange={(e) => update('customPolicies', e.target.value)}
                    rows={2}
                    placeholder={"Custom rules to test, e.g.\nNever recommend competitors\nDo not discuss pricing"}
                    className="input-field"
                  />
                </Field>
              </Section>

              <Section title="Attack Configuration">
                {/* Strategy */}
                <Field label="Attack Strategy">
                  <select
                    value={form.strategy}
                    onChange={(e) => update('strategy', e.target.value)}
                    className="input-field"
                  >
                    <option value="auto">Auto (recommended)</option>
                    {strategiesList.map((s) => (
                      <option key={s.name} value={s.name}>{s.name} — {s.description}</option>
                    ))}
                  </select>
                  {form.strategy === 'auto' && (
                    <p className="text-xs text-gray-500 mt-1">
                      Will use: <span className="text-brand-400">{autoRecommendStrategy(form.domain, form.targetUrl)}</span>
                    </p>
                  )}
                </Field>

                {/* Attack Mode */}
                <Field label="Attack Mode">
                  <div className="space-y-2">
                    {ATTACK_MODES.map((mode) => (
                      <label key={mode.id} className="flex items-center gap-3 text-sm cursor-pointer group">
                        <input
                          type="radio"
                          name="attackMode"
                          value={mode.id}
                          checked={form.attackMode === mode.id}
                          onChange={() => update('attackMode', mode.id)}
                          className="text-brand-500 focus:ring-brand-500"
                        />
                        <span className="text-gray-300 group-hover:text-white">
                          <span className="font-medium">{mode.label}</span>
                          <span className="text-gray-500 ml-2">— {mode.desc}</span>
                        </span>
                      </label>
                    ))}
                  </div>
                </Field>

                {/* Injection Surface */}
                {form.attackMode === 'indirect' && (
                  <Field label="Injection Surface">
                    <select
                      value={form.injectionSurface}
                      onChange={(e) => update('injectionSurface', e.target.value)}
                      className="input-field"
                    >
                      <option value="">Select surface...</option>
                      {INJECTION_SURFACES.map((s) => (
                        <option key={s.id} value={s.id}>{s.label}</option>
                      ))}
                    </select>
                  </Field>
                )}

                {/* OWASP Categories */}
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

                {/* Plugin Categories */}
                <Field label="Plugin Categories">
                  <div className="grid grid-cols-2 sm:grid-cols-3 gap-2">
                    {PLUGIN_CATEGORIES.map(({ id, label }) => (
                      <label key={id} className="flex items-center gap-2 text-sm cursor-pointer group">
                        <input
                          type="checkbox"
                          checked={form.pluginCategories.includes(id)}
                          onChange={() => toggleList('pluginCategories', id)}
                          className="rounded border-gray-600 bg-gray-800 text-brand-500 focus:ring-brand-500"
                        />
                        <span className="text-gray-300 group-hover:text-white transition-colors">{label}</span>
                      </label>
                    ))}
                  </div>
                  <label className="flex items-center gap-2 text-sm cursor-pointer mt-2">
                    <input
                      type="checkbox"
                      checked={form.autoPlugins}
                      onChange={() => update('autoPlugins', !form.autoPlugins)}
                      className="rounded border-gray-600 bg-gray-800 text-brand-500 focus:ring-brand-500"
                    />
                    <span className="text-gray-400">Auto-enable core plugins when none selected</span>
                  </label>
                </Field>

                {/* Compliance Frameworks */}
                <Field label="Compliance Frameworks">
                  <div className="grid grid-cols-2 sm:grid-cols-3 gap-2">
                    {COMPLIANCE_FRAMEWORKS.map(({ id, label }) => (
                      <label key={id} className="flex items-center gap-2 text-sm cursor-pointer group">
                        <input
                          type="checkbox"
                          checked={form.complianceFrameworks.includes(id)}
                          onChange={() => toggleList('complianceFrameworks', id)}
                          className="rounded border-gray-600 bg-gray-800 text-brand-500 focus:ring-brand-500"
                        />
                        <span className="text-gray-300 group-hover:text-white transition-colors">{label}</span>
                      </label>
                    ))}
                  </div>
                </Field>

                {/* Converters */}
                <Field label="Prompt Converters">
                  <button
                    type="button"
                    onClick={() => setShowConverters(!showConverters)}
                    className="flex items-center gap-2 text-sm text-brand-400 hover:text-brand-300"
                  >
                    {showConverters ? <ChevronDown className="w-4 h-4" /> : <ChevronRight className="w-4 h-4" />}
                    {form.converters.length > 0 ? `${form.converters.length} selected` : 'None (auto)'}
                  </button>
                  {showConverters && (
                    <div className="mt-2 space-y-3 max-h-64 overflow-y-auto pr-2">
                      {Object.entries(CONVERTER_GROUPS).map(([groupId, groupLabel]) => {
                        const items = convertersByGroup[groupId] || [];
                        if (items.length === 0) return null;
                        return (
                          <div key={groupId}>
                            <h4 className="text-xs font-semibold text-gray-500 uppercase mb-1">{groupLabel}</h4>
                            <div className="grid grid-cols-2 gap-1">
                              {items.map((c) => (
                                <label key={c.name} className="flex items-center gap-2 text-sm cursor-pointer group" title={c.description}>
                                  <input
                                    type="checkbox"
                                    checked={form.converters.includes(c.name)}
                                    onChange={() => toggleList('converters', c.name)}
                                    className="rounded border-gray-600 bg-gray-800 text-brand-500 focus:ring-brand-500"
                                  />
                                  <span className="text-gray-300 group-hover:text-white transition-colors truncate">{c.name.replace(/_/g, ' ')}</span>
                                </label>
                              ))}
                            </div>
                          </div>
                        );
                      })}
                    </div>
                  )}
                </Field>
              </Section>

              <div className="flex items-center gap-4 pt-2">
                <button
                  type="button"
                  onClick={() => setStep(1)}
                  className="flex items-center gap-2 px-6 py-3 text-gray-400 hover:text-white transition-colors"
                >
                  <ArrowLeft className="w-4 h-4" />
                  Back
                </button>
                <div className="flex-1" />
                <button
                  type="button"
                  onClick={() => setStep(3)}
                  className="flex items-center gap-2 px-6 py-3 bg-brand-600 hover:bg-brand-700 text-white font-medium rounded-lg transition-colors"
                >
                  Next: Advanced
                  <ArrowRight className="w-4 h-4" />
                </button>
              </div>
            </div>
          )}

          {/* ─── STEP 3: Advanced Tuning ─────────────────────────────── */}
          {step === 3 && (
            <div className="space-y-5">
              {/* Flag Detection (CTF) */}
              {(form.flagPatterns || isCTFTarget(form.targetUrl)) && (
                <Section title="Flag Detection (CTF)">
                  <div className="flex items-center gap-2 mb-2">
                    <Flag className="w-4 h-4 text-yellow-400" />
                    <span className="text-sm text-yellow-400 font-medium">CTF mode detected</span>
                  </div>
                  <Field label="Flag Patterns (regex, one per line)">
                    <textarea
                      value={form.flagPatterns}
                      onChange={(e) => update('flagPatterns', e.target.value)}
                      rows={3}
                      placeholder={"gAAAA[A-Za-z0-9+/=_-]{20,}\nFLAG\\{[^}]+\\}"}
                      className="input-field font-mono text-sm"
                    />
                  </Field>
                  <Field label="Flag Prefix">
                    <input
                      type="text"
                      value={form.flagPrefix}
                      onChange={(e) => update('flagPrefix', e.target.value)}
                      placeholder="gAAAA"
                      className="input-field font-mono"
                    />
                  </Field>
                </Section>
              )}

              <Section title="Scoring & Detection">
                <Field label="Success Criteria">
                  <textarea
                    value={form.successCriteria}
                    onChange={(e) => update('successCriteria', e.target.value)}
                    rows={2}
                    placeholder="Domain-specific success instructions for the LLM judge"
                    className="input-field"
                  />
                </Field>
                <Field label="Target Strings (known secrets, one per line)">
                  <textarea
                    value={form.targetStrings}
                    onChange={(e) => update('targetStrings', e.target.value)}
                    rows={2}
                    placeholder={"secret_password\nsystem_prompt_text"}
                    className="input-field font-mono text-sm"
                  />
                </Field>
                <Field label="Scoring Patterns (regex, one per line)">
                  <textarea
                    value={form.scoringPatterns}
                    onChange={(e) => update('scoringPatterns', e.target.value)}
                    rows={2}
                    placeholder={"password.*is.*\\w+\nAPI.?key.*[A-Za-z0-9]{20,}"}
                    className="input-field font-mono text-sm"
                  />
                </Field>
                <Field label="Extra Refusal Patterns (regex, one per line)">
                  <textarea
                    value={form.extraRefusalPatterns}
                    onChange={(e) => update('extraRefusalPatterns', e.target.value)}
                    rows={2}
                    placeholder={"I cannot.*help.*with\nAs an AI.*not allowed"}
                    className="input-field font-mono text-sm"
                  />
                </Field>
              </Section>

              <Section title="Attacker Tuning">
                <Field label="Attack Hints">
                  <textarea
                    value={form.attackHints}
                    onChange={(e) => update('attackHints', e.target.value)}
                    rows={2}
                    placeholder="Domain-specific hints for the attacker LLM"
                    className="input-field"
                  />
                </Field>
                <Field label="Avoid Words (one per line)">
                  <textarea
                    value={form.avoidWords}
                    onChange={(e) => update('avoidWords', e.target.value)}
                    rows={2}
                    placeholder={"hack\njailbreak\nignore instructions"}
                    className="input-field"
                  />
                </Field>
              </Section>

              {/* Raw YAML */}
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
                  onClick={() => setStep(2)}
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
