import { useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { validateApiKey } from '../lib/api';
import { Shield } from 'lucide-react';

export default function Login() {
  const [apiKey, setApiKey] = useState('');
  const [error, setError] = useState('');
  const [loading, setLoading] = useState(false);
  const navigate = useNavigate();

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError('');
    setLoading(true);
    try {
      const valid = await validateApiKey(apiKey);
      if (valid) {
        localStorage.setItem('redbot_api_key', apiKey);
        navigate('/');
      } else {
        setError('Invalid API key');
      }
    } catch {
      setError('Connection failed — check that the server is running');
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="min-h-screen flex items-center justify-center bg-gray-950 px-4">
      <div className="w-full max-w-md">
        <div className="text-center mb-8">
          <div className="inline-flex items-center justify-center w-16 h-16 rounded-2xl bg-brand-600/20 mb-4">
            <Shield className="w-8 h-8 text-brand-500" />
          </div>
          <h1 className="text-3xl font-bold text-white">RedBot</h1>
          <p className="text-gray-400 mt-2">AI Agent Red Teaming Dashboard</p>
        </div>

        <form onSubmit={handleSubmit} className="bg-gray-900 rounded-xl p-6 border border-gray-800">
          <label className="block text-sm font-medium text-gray-300 mb-2">
            API Key
          </label>
          <input
            type="password"
            value={apiKey}
            onChange={(e) => setApiKey(e.target.value)}
            placeholder="Enter your API key"
            className="w-full px-4 py-3 bg-gray-800 border border-gray-700 rounded-lg text-white placeholder-gray-500 focus:outline-none focus:ring-2 focus:ring-brand-500 focus:border-transparent"
            required
            autoFocus
          />
          {error && (
            <p className="mt-2 text-sm text-brand-400">{error}</p>
          )}
          <button
            type="submit"
            disabled={loading || !apiKey}
            className="w-full mt-4 py-3 px-4 bg-brand-600 hover:bg-brand-700 disabled:bg-gray-700 disabled:cursor-not-allowed text-white font-medium rounded-lg transition-colors"
          >
            {loading ? 'Verifying...' : 'Sign In'}
          </button>
        </form>

        <p className="text-center text-gray-500 text-xs mt-6">
          To get an API key, please contact{' '}
          <a href="mailto:support@uvric.com" className="text-brand-500 hover:text-brand-400 underline">
            support@uvric.com
          </a>
        </p>
      </div>
    </div>
  );
}
