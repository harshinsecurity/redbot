import { useEffect, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import {
  createScan,
  getConfigTemplates,
  validateConfig,
  type ConfigTemplate,
} from '../lib/api';
import { ArrowLeft, Play, CheckCircle2, XCircle, Zap } from 'lucide-react';

export default function NewScan() {
  const [templates, setTemplates] = useState<ConfigTemplate[]>([]);
  const [selectedTemplate, setSelectedTemplate] = useState<string>('');
  const [scanName, setScanName] = useState('');
  const [configYaml, setConfigYaml] = useState('');
  const [validationResult, setValidationResult] = useState<{
    valid: boolean;
    error?: string;
    context_name?: string;
  } | null>(null);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState('');
  const navigate = useNavigate();

  useEffect(() => {
    getConfigTemplates().then((t) => {
      setTemplates(t);
      if (t.length > 0) {
        setSelectedTemplate(t[0].id);
        setConfigYaml(t[0].yaml_content);
        setScanName(t[0].name);
      }
    });
  }, []);

  const handleTemplateChange = (id: string) => {
    setSelectedTemplate(id);
    const tpl = templates.find((t) => t.id === id);
    if (tpl) {
      setConfigYaml(tpl.yaml_content);
      setScanName(tpl.name);
    }
    setValidationResult(null);
  };

  const handleValidate = async () => {
    try {
      const result = await validateConfig(configYaml);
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
      const resp = await createScan(scanName, configYaml);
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
        <div className="max-w-4xl mx-auto px-4 sm:px-6 lg:px-8 h-16 flex items-center gap-4">
          <button
            onClick={() => navigate('/')}
            className="p-2 text-gray-400 hover:text-white transition-colors"
          >
            <ArrowLeft className="w-5 h-5" />
          </button>
          <h1 className="text-xl font-bold text-white">New Scan</h1>
        </div>
      </header>

      <main className="max-w-4xl mx-auto px-4 sm:px-6 lg:px-8 py-8">
        <form onSubmit={handleSubmit} className="space-y-6">
          {/* Scan Name */}
          <div>
            <label className="block text-sm font-medium text-gray-300 mb-2">
              Scan Name
            </label>
            <input
              type="text"
              value={scanName}
              onChange={(e) => setScanName(e.target.value)}
              placeholder="My Security Scan"
              className="w-full px-4 py-3 bg-gray-900 border border-gray-700 rounded-lg text-white placeholder-gray-500 focus:outline-none focus:ring-2 focus:ring-brand-500"
            />
          </div>

          {/* Template Selector */}
          <div>
            <label className="block text-sm font-medium text-gray-300 mb-2">
              Config Template
            </label>
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
              {templates.map((tpl) => (
                <button
                  key={tpl.id}
                  type="button"
                  onClick={() => handleTemplateChange(tpl.id)}
                  className={`p-4 rounded-lg border text-left transition-all ${
                    selectedTemplate === tpl.id
                      ? 'border-brand-500 bg-brand-500/10'
                      : 'border-gray-700 bg-gray-900 hover:border-gray-600'
                  }`}
                >
                  <div className="flex items-center gap-2 mb-1">
                    {tpl.id === 'demo-agent' && (
                      <Zap className="w-4 h-4 text-yellow-400" />
                    )}
                    <p className="font-medium text-white text-sm">{tpl.name}</p>
                  </div>
                  <p className="text-xs text-gray-400">{tpl.description}</p>
                </button>
              ))}
            </div>
          </div>

          {/* YAML Editor */}
          <div>
            <div className="flex items-center justify-between mb-2">
              <label className="text-sm font-medium text-gray-300">
                Configuration (YAML)
              </label>
              <button
                type="button"
                onClick={handleValidate}
                className="text-xs text-brand-400 hover:text-brand-300 transition-colors"
              >
                Validate Config
              </button>
            </div>
            <textarea
              value={configYaml}
              onChange={(e) => {
                setConfigYaml(e.target.value);
                setValidationResult(null);
              }}
              rows={20}
              spellCheck={false}
              className="yaml-editor w-full px-4 py-3 bg-gray-900 border border-gray-700 rounded-lg text-green-300 text-sm leading-relaxed focus:outline-none focus:ring-2 focus:ring-brand-500 resize-y"
            />
            {validationResult && (
              <div
                className={`mt-2 flex items-center gap-2 text-sm ${
                  validationResult.valid ? 'text-green-400' : 'text-red-400'
                }`}
              >
                {validationResult.valid ? (
                  <>
                    <CheckCircle2 className="w-4 h-4" />
                    <span>
                      Valid config — target: {validationResult.context_name}
                    </span>
                  </>
                ) : (
                  <>
                    <XCircle className="w-4 h-4" />
                    <span>{validationResult.error}</span>
                  </>
                )}
              </div>
            )}
          </div>

          {error && (
            <div className="p-3 bg-red-500/10 border border-red-800 rounded-lg text-red-400 text-sm">
              {error}
            </div>
          )}

          {/* Submit */}
          <div className="flex items-center gap-4">
            <button
              type="submit"
              disabled={submitting || !configYaml.trim()}
              className="flex items-center gap-2 px-6 py-3 bg-brand-600 hover:bg-brand-700 disabled:bg-gray-700 disabled:cursor-not-allowed text-white font-medium rounded-lg transition-colors"
            >
              <Play className="w-4 h-4" />
              {submitting ? 'Starting...' : 'Start Scan'}
            </button>
            <button
              type="button"
              onClick={() => navigate('/')}
              className="px-6 py-3 text-gray-400 hover:text-white transition-colors"
            >
              Cancel
            </button>
          </div>
        </form>
      </main>
    </div>
  );
}
