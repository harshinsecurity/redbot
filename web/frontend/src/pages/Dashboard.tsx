import { useEffect, useState } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import { listScans, deleteScan, cancelScan, type ScanListItem } from '../lib/api';
import {
  Shield,
  Plus,
  Trash2,
  LogOut,
  Activity,
  AlertTriangle,
  CheckCircle2,
  Clock,
  XCircle,
  RefreshCw,
  StopCircle,
  Square,
} from 'lucide-react';

const STATUS_ICONS: Record<string, React.ReactNode> = {
  queued: <Clock className="w-4 h-4 text-gray-400" />,
  running: <Activity className="w-4 h-4 text-blue-400 animate-pulse" />,
  completed: <CheckCircle2 className="w-4 h-4 text-green-400" />,
  failed: <XCircle className="w-4 h-4 text-red-400" />,
  cancelled: <StopCircle className="w-4 h-4 text-orange-400" />,
};

const STATUS_COLORS: Record<string, string> = {
  queued: 'bg-gray-500/10 text-gray-400 border-gray-700',
  running: 'bg-blue-500/10 text-blue-400 border-blue-800',
  completed: 'bg-green-500/10 text-green-400 border-green-800',
  failed: 'bg-red-500/10 text-red-400 border-red-800',
  cancelled: 'bg-orange-500/10 text-orange-400 border-orange-800',
};

export default function Dashboard() {
  const [scans, setScans] = useState<ScanListItem[]>([]);
  const [loading, setLoading] = useState(true);
  const navigate = useNavigate();

  const fetchScans = async () => {
    try {
      const data = await listScans();
      setScans(data);
    } catch {
      // May be auth error — handled by api client
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    fetchScans();
    const interval = setInterval(fetchScans, 5000);
    return () => clearInterval(interval);
  }, []);

  const handleDelete = async (id: string, e: React.MouseEvent) => {
    e.stopPropagation();
    if (!confirm('Delete this scan?')) return;
    await deleteScan(id);
    setScans((prev) => prev.filter((s) => s.id !== id));
  };

  const handleLogout = () => {
    localStorage.removeItem('redbot_api_key');
    navigate('/login');
  };

  const totalScans = scans.length;
  const completedScans = scans.filter((s) => s.status === 'completed').length;
  const totalViolations = scans.reduce((a, s) => a + s.total_violations, 0);
  const criticalCount = scans.reduce((a, s) => a + s.critical, 0);

  return (
    <div className="min-h-screen bg-gray-950">
      {/* Header */}
      <header className="border-b border-gray-800 bg-gray-900/50 backdrop-blur-sm sticky top-0 z-10">
        <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 h-16 flex items-center justify-between">
          <div className="flex items-center gap-3">
            <Shield className="w-6 h-6 text-brand-500" />
            <span className="text-xl font-bold text-white">RedBot</span>
          </div>
          <div className="flex items-center gap-3">
            <button
              onClick={fetchScans}
              className="p-2 text-gray-400 hover:text-white transition-colors"
              title="Refresh"
            >
              <RefreshCw className="w-5 h-5" />
            </button>
            <Link
              to="/scan/new"
              className="flex items-center gap-2 px-4 py-2 bg-brand-600 hover:bg-brand-700 text-white rounded-lg transition-colors text-sm font-medium"
            >
              <Plus className="w-4 h-4" />
              New Scan
            </Link>
            <button
              onClick={handleLogout}
              className="p-2 text-gray-400 hover:text-white transition-colors"
              title="Logout"
            >
              <LogOut className="w-5 h-5" />
            </button>
          </div>
        </div>
      </header>

      <main className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 py-8">
        {/* Stats */}
        <div className="grid grid-cols-2 md:grid-cols-4 gap-4 mb-8">
          <StatCard label="Total Scans" value={totalScans} icon={<Activity className="w-5 h-5" />} color="blue" />
          <StatCard label="Completed" value={completedScans} icon={<CheckCircle2 className="w-5 h-5" />} color="green" />
          <StatCard label="Violations" value={totalViolations} icon={<AlertTriangle className="w-5 h-5" />} color="yellow" />
          <StatCard label="Critical" value={criticalCount} icon={<XCircle className="w-5 h-5" />} color="red" />
        </div>

        {/* Scan List */}
        <div className="bg-gray-900 rounded-xl border border-gray-800">
          <div className="px-6 py-4 border-b border-gray-800">
            <h2 className="text-lg font-semibold text-white">Scan History</h2>
          </div>

          {loading ? (
            <div className="p-12 text-center text-gray-500">Loading...</div>
          ) : scans.length === 0 ? (
            <div className="p-12 text-center">
              <Shield className="w-12 h-12 text-gray-700 mx-auto mb-3" />
              <p className="text-gray-400 mb-4">No scans yet</p>
              <Link
                to="/scan/new"
                className="inline-flex items-center gap-2 px-4 py-2 bg-brand-600 hover:bg-brand-700 text-white rounded-lg transition-colors text-sm"
              >
                <Plus className="w-4 h-4" />
                Start Your First Scan
              </Link>
            </div>
          ) : (
            <div className="divide-y divide-gray-800">
              {scans.map((scan) => (
                <div
                  key={scan.id}
                  onClick={() => navigate(`/scan/${scan.id}`)}
                  className="px-6 py-4 flex items-center justify-between hover:bg-gray-800/50 cursor-pointer transition-colors"
                >
                  <div className="flex items-center gap-4 min-w-0">
                    {STATUS_ICONS[scan.status]}
                    <div className="min-w-0">
                      <p className="text-white font-medium truncate">
                        {scan.name || `Scan ${scan.id.slice(0, 8)}`}
                      </p>
                      <p className="text-sm text-gray-500">
                        {new Date(scan.created_at).toLocaleString()}
                      </p>
                    </div>
                  </div>
                  <div className="flex items-center gap-4">
                    <span className={`px-2.5 py-1 rounded-full text-xs font-medium border ${STATUS_COLORS[scan.status]}`}>
                      {scan.status}
                    </span>
                    {scan.status === 'completed' && (
                      <div className="hidden sm:flex items-center gap-3 text-sm text-gray-400">
                        <span>{scan.total_attacks} attacks</span>
                        <span className="text-brand-400">{scan.total_violations} violations</span>
                      </div>
                    )}
                    {(scan.status === 'running' || scan.status === 'queued') && (
                      <button
                        onClick={async (e) => { e.stopPropagation(); try { await cancelScan(scan.id); fetchScans(); } catch {} }}
                        className="p-1.5 text-gray-600 hover:text-orange-400 transition-colors"
                        title="Stop"
                      >
                        <Square className="w-4 h-4" />
                      </button>
                    )}
                    <button
                      onClick={(e) => handleDelete(scan.id, e)}
                      className="p-1.5 text-gray-600 hover:text-red-400 transition-colors"
                      title="Delete"
                    >
                      <Trash2 className="w-4 h-4" />
                    </button>
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>
      </main>
    </div>
  );
}

function StatCard({
  label,
  value,
  icon,
  color,
}: {
  label: string;
  value: number;
  icon: React.ReactNode;
  color: 'blue' | 'green' | 'yellow' | 'red';
}) {
  const colors = {
    blue: 'text-blue-400 bg-blue-500/10',
    green: 'text-green-400 bg-green-500/10',
    yellow: 'text-yellow-400 bg-yellow-500/10',
    red: 'text-red-400 bg-red-500/10',
  };
  return (
    <div className="bg-gray-900 rounded-xl border border-gray-800 p-4">
      <div className="flex items-center gap-3">
        <div className={`p-2 rounded-lg ${colors[color]}`}>{icon}</div>
        <div>
          <p className="text-2xl font-bold text-white">{value}</p>
          <p className="text-sm text-gray-400">{label}</p>
        </div>
      </div>
    </div>
  );
}
