import { Routes, Route, Navigate } from 'react-router-dom';
import Login from './pages/Login';
import Dashboard from './pages/Dashboard';
import NewScan from './pages/NewScan';
import ScanView from './pages/ScanView';

function PrivateRoute({ children }: { children: React.ReactNode }) {
  const token = localStorage.getItem('redbot_api_key');
  if (!token) return <Navigate to="/login" replace />;
  return <>{children}</>;
}

export default function App() {
  return (
    <Routes>
      <Route path="/login" element={<Login />} />
      <Route
        path="/"
        element={
          <PrivateRoute>
            <Dashboard />
          </PrivateRoute>
        }
      />
      <Route
        path="/scan/new"
        element={
          <PrivateRoute>
            <NewScan />
          </PrivateRoute>
        }
      />
      <Route
        path="/scan/:id"
        element={
          <PrivateRoute>
            <ScanView />
          </PrivateRoute>
        }
      />
      <Route path="*" element={<Navigate to="/" replace />} />
    </Routes>
  );
}
