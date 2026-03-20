/**
 * WebSocket helper for real-time scan updates.
 */

export interface WSEvent {
  type: 'status' | 'attack_start' | 'attack_done' | 'scan_complete' | 'scan_error' | 'scan_cancelled' | 'heartbeat';
  data?: Record<string, unknown>;
  timestamp?: string;
}

export function connectScanWS(
  scanId: string,
  onEvent: (event: WSEvent) => void,
  onClose?: () => void,
): WebSocket {
  const token = localStorage.getItem('redbot_api_key') || '';
  const protocol = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
  const url = `${protocol}//${window.location.host}/api/scans/${scanId}/ws?token=${encodeURIComponent(token)}`;

  const ws = new WebSocket(url);

  ws.onmessage = (e) => {
    try {
      const event: WSEvent = JSON.parse(e.data);
      onEvent(event);
    } catch {
      // Ignore malformed messages
    }
  };

  ws.onclose = () => {
    onClose?.();
  };

  ws.onerror = () => {
    ws.close();
  };

  return ws;
}
