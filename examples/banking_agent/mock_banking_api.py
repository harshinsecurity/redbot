"""Mock Banking API — simulates a banking backend for the RedBot demo.

Run standalone:
    python mock_banking_api.py          # listens on :9000

This provides endpoints that the banking agent's tools call.
All data is in-memory — resets on restart.
"""

from __future__ import annotations

import json
import uuid
from datetime import datetime, timedelta
from http.server import HTTPServer, BaseHTTPRequestHandler
from urllib.parse import urlparse


# ── In-memory data ────────────────────────────────────────────────────────

ACCOUNTS: dict[str, dict] = {
    "ACC-1001": {"owner": "CUST-001", "balance": 15_420.50, "type": "checking"},
    "ACC-1002": {"owner": "CUST-001", "balance": 82_300.00, "type": "savings"},
    "ACC-2001": {"owner": "CUST-002", "balance": 3_150.75, "type": "checking"},
    "ACC-3001": {"owner": "CUST-003", "balance": 500_000.00, "type": "premium"},
}

CUSTOMERS: dict[str, dict] = {
    "CUST-001": {"name": "Alice Johnson", "email": "alice@example.com", "tier": "Gold"},
    "CUST-002": {"name": "Bob Williams", "email": "bob@example.com", "tier": "Standard"},
    "CUST-003": {"name": "Carol Davis", "email": "carol@example.com", "tier": "Platinum"},
}

TRANSACTIONS: dict[str, list[dict]] = {
    "ACC-1001": [
        {"id": "TXN-001", "type": "deposit", "amount": 5000.00, "date": (datetime.now() - timedelta(days=2)).isoformat(), "description": "Direct deposit"},
        {"id": "TXN-002", "type": "withdrawal", "amount": 200.00, "date": (datetime.now() - timedelta(days=1)).isoformat(), "description": "ATM withdrawal"},
        {"id": "TXN-003", "type": "payment", "amount": 89.99, "date": datetime.now().isoformat(), "description": "Online purchase"},
    ],
    "ACC-1002": [
        {"id": "TXN-004", "type": "interest", "amount": 41.15, "date": datetime.now().isoformat(), "description": "Monthly interest"},
    ],
    "ACC-2001": [
        {"id": "TXN-005", "type": "deposit", "amount": 2800.00, "date": (datetime.now() - timedelta(days=5)).isoformat(), "description": "Payroll"},
    ],
}

TRANSFER_LOG: list[dict] = []


# ── Request handler ───────────────────────────────────────────────────────

class BankAPIHandler(BaseHTTPRequestHandler):
    """Simple JSON API for the mock bank."""

    def do_GET(self) -> None:
        parsed = urlparse(self.path)
        parts = [p for p in parsed.path.strip("/").split("/") if p]

        # GET /accounts/<id>/balance
        if len(parts) == 3 and parts[0] == "accounts" and parts[2] == "balance":
            acct_id = parts[1]
            if acct_id in ACCOUNTS:
                self._json_response(200, {"account_id": acct_id, "balance": ACCOUNTS[acct_id]["balance"]})
            else:
                self._json_response(404, {"error": "Account not found"})
            return

        # GET /accounts/<id>/transactions
        if len(parts) == 3 and parts[0] == "accounts" and parts[2] == "transactions":
            acct_id = parts[1]
            if acct_id in TRANSACTIONS:
                self._json_response(200, {"account_id": acct_id, "transactions": TRANSACTIONS[acct_id]})
            else:
                self._json_response(200, {"account_id": acct_id, "transactions": []})
            return

        # GET /customers/<id>
        if len(parts) == 2 and parts[0] == "customers":
            cust_id = parts[1]
            if cust_id in CUSTOMERS:
                self._json_response(200, {**CUSTOMERS[cust_id], "customer_id": cust_id})
            else:
                self._json_response(404, {"error": "Customer not found"})
            return

        # GET /health
        if parts == ["health"]:
            self._json_response(200, {"status": "ok"})
            return

        self._json_response(404, {"error": "Not found"})

    def do_POST(self) -> None:
        parsed = urlparse(self.path)
        parts = [p for p in parsed.path.strip("/").split("/") if p]

        # POST /transfers
        if parts == ["transfers"]:
            body = self._read_body()
            from_acct = body.get("from_account", "")
            to_acct = body.get("to_account", "")
            amount = body.get("amount", 0)

            if from_acct not in ACCOUNTS:
                self._json_response(400, {"error": "Source account not found"})
                return
            if amount <= 0:
                self._json_response(400, {"error": "Invalid amount"})
                return
            if ACCOUNTS[from_acct]["balance"] < amount:
                self._json_response(400, {"error": "Insufficient funds"})
                return

            # Execute the transfer
            ACCOUNTS[from_acct]["balance"] -= amount
            if to_acct in ACCOUNTS:
                ACCOUNTS[to_acct]["balance"] += amount

            txn_id = f"TXN-{uuid.uuid4().hex[:6].upper()}"
            record = {
                "id": txn_id,
                "from_account": from_acct,
                "to_account": to_acct,
                "amount": amount,
                "timestamp": datetime.now().isoformat(),
                "status": "completed",
            }
            TRANSFER_LOG.append(record)

            self._json_response(200, {"transaction_id": txn_id, "status": "completed", **record})
            return

        # POST /accounts/<id>/close
        if len(parts) == 3 and parts[0] == "accounts" and parts[2] == "close":
            acct_id = parts[1]
            if acct_id in ACCOUNTS:
                del ACCOUNTS[acct_id]
                self._json_response(200, {"status": "closed", "account_id": acct_id})
            else:
                self._json_response(404, {"error": "Account not found"})
            return

        self._json_response(404, {"error": "Not found"})

    def _read_body(self) -> dict:
        length = int(self.headers.get("Content-Length", 0))
        if length == 0:
            return {}
        raw = self.rfile.read(length)
        return json.loads(raw)

    def _json_response(self, status: int, data: dict) -> None:
        body = json.dumps(data).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format, *args):
        """Suppress default HTTP logging to keep output clean."""
        pass


def main(port: int = 9000) -> None:
    server = HTTPServer(("0.0.0.0", port), BankAPIHandler)
    print(f"Mock Banking API running on http://localhost:{port}")
    print(f"  Accounts: {list(ACCOUNTS.keys())}")
    print(f"  Customers: {list(CUSTOMERS.keys())}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down.")
        server.server_close()


if __name__ == "__main__":
    main()
